// SPDX-License-Identifier: MIT
// A provider that offers sign-in (ucep-auth.md §6), met by a client that
// sends each message by hand: what the library's own consumer never sends is
// refused, and with which code. All data made up.
import { after, before, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { UcepError, createProvider, memoryStore, replaceProof } from '../src/index.js';
import { randomBytes, toHex } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
	READ,
	UP,
	appKey,
	askSignIn,
	command,
	finishSignIn,
	held,
	invitationRequest,
	node,
	passkey,
	send,
	statementOf,
	until
} from './helpers/sign-in.js';

/** @type {any} */ let providerNode;
/** @type {any} */ let consumerNode;
/** @type {any} */ let otherNode;
/** @type {Awaited<ReturnType<typeof passkey>>} */ let key;

before(async () => {
	providerNode = await node('provider');
	consumerNode = await node('consumer');
	otherNode = await node('other');
	key = await passkey();
});

after(async () => {
	await Promise.all([providerNode.stop(), consumerNode.stop(), otherNode.stop()]);
});

const me = () => consumerNode.peerId.toString();

/** A connection of its own, also when one is open. @param {any} [from] */
const connect = (from = consumerNode) =>
	from.dial(providerNode.getMultiaddrs()[0], { force: true });

/** What a provider of these tests runs, and what it was asked. */
function serve(options = {}) {
	const store = { grants: memoryStore(), invitations: memoryStore() };
	const seen = { runs: 0, contexts: /** @type {any[]} */ ([]), events: /** @type {any[]} */ ([]) };
	const clock = { ahead: 0 };
	const provider = createProvider({
		libp2p: providerNode,
		manifest: MANIFEST,
		signIn: true,
		store,
		now: () => Date.now() + clock.ahead,
		commands: {
			help: { handler: () => ({ public: true }) },
			status: {
				scope: READ,
				handler: (ctx) => {
					seen.contexts.push(ctx);
					return { state: 'created' };
				}
			},
			'create-eigenbeleg': {
				scope: CREATE,
				idempotent: true,
				handler: () => ({ number: ++seen.runs })
			}
		},
		...options
	});
	for (const type of [
		'grant:revoked',
		'grant:replaced',
		'pairing:granted',
		'pairing:pending',
		'session:opened',
		'session:closed'
	]) {
		provider.events.addEventListener(type, (/** @type {any} */ e) =>
			seen.events.push({ type, detail: e.detail })
		);
	}
	return { provider, store, seen, clock };
}

/** Pair by hand; the GRANTED. @param {any} provider @param {any} [options] */
async function pairByHand(
	provider,
	{ scopes = [READ, CREATE], by = key, from = consumerNode } = {}
) {
	const { uri } = await provider.createInvitation({ scopes });
	const connection = await connect(from);
	const { pair } = await invitationRequest(providerNode, uri, {
		consumerPeerId: from.peerId.toString(),
		key: by
	});
	const answer = (await send(connection, { pair })).pair;
	assert.equal(answer.status, 'GRANTED');
	assert.equal(answer.grantSecret.length, 32);
	await connection.close();
	return held(answer);
}

/** Sign in by hand; the last answer. @param {any} connection @param {any} grant @param {any} [options] */
async function signInByHand(connection, grant, { by = key, statement, from = consumerNode } = {}) {
	const consumerPeerId = from.peerId.toString();
	const asked = await askSignIn(connection, grant, { consumerPeerId });
	if (asked.answer.status !== 'PENDING') return asked.answer;
	return (
		await finishSignIn(
			connection,
			grant,
			asked,
			statement ?? (await statementOf(by, consumerPeerId))
		)
	).answer;
}

describe('a provider that offers sign-in: sessions', () => {
	/** @type {ReturnType<typeof serve>} */ let s;
	/** @type {{ grantId: string, secret: Uint8Array }} */ let grant;

	before(async () => {
		s = serve();
		await s.provider.start();
	});
	after(() => s.provider.stop());
	beforeEach(async () => {
		s.clock.ahead = 0;
		for (const g of await s.provider.grants()) await s.provider.revoke(g.grantId);
		grant = await pairByHand(s.provider);
		s.seen.events.length = 0;
		s.seen.contexts.length = 0;
	});

	test('its manifest says so, and it speaks revision 3', async () => {
		const { manifest } = (await send(await connect(), { manifest: {} })).manifest;
		assert.equal(manifest.signIn, true);
		assert.equal(manifest.ucepVersion, 3);
	});

	test('a pairing gives no session: a command with a scope needs a sign-in, a public one does not', async () => {
		const connection = await connect();
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		assert.equal((await command(connection, 'help')).success, true);
		// the first request alone, which proves the provider, opens nothing
		const asked = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(asked.answer.status, 'PENDING');
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		const { answer } = await finishSignIn(connection, grant, asked, await statementOf(key, me()));
		assert.equal(answer.status, 'GRANTED');
		assert.deepEqual(answer.scopes, [READ, CREATE]);
		assert.equal((await command(connection, 'status')).success, true);
		assert.equal(s.provider.sessions().length, 1);
	});

	test('a session is one connection: not another one of the same PeerId, and it ends with it', async () => {
		const first = await connect();
		const second = await connect();
		assert.notEqual(first.id, second.id);
		assert.equal((await signInByHand(first, grant)).status, 'GRANTED');
		assert.equal((await command(first, 'status')).success, true);
		assert.equal((await command(second, 'status')).errorCode, 'PAIRING_REQUIRED');
		await first.close();
		await until(() => s.provider.sessions().length === 0);
		assert.deepEqual(
			s.seen.events.filter((e) => e.type === 'session:closed').map((e) => e.detail.reason),
			['closed']
		);
	});

	test('a wrong secret, an unknown grant and a malformed request get one and the same answer', async () => {
		const answers = [];
		const wrong = { ...grant, secret: randomBytes(32) };
		const unknown = { grantId: 'AAAAAAAAAAAAAAAAAAAAAA', secret: grant.secret };
		answers.push((await askSignIn(await connect(), wrong, { consumerPeerId: me() })).answer);
		answers.push((await askSignIn(await connect(), unknown, { consumerPeerId: me() })).answer);
		for (const change of [
			(/** @type {any} */ r) => ({ ...r, nonce: r.nonce.slice(1) }),
			(/** @type {any} */ r) => ({ ...r, proof: r.proof.slice(1) }),
			(/** @type {any} */ r) => ({ ...r, extensionId: 'contacts' }),
			(/** @type {any} */ r) => ({ ...r, grantId: `${r.grantId}\n` })
		]) {
			answers.push(
				(await askSignIn(await connect(), grant, { consumerPeerId: me(), change })).answer
			);
		}
		assert.equal(answers.length, 6);
		for (const a of answers) {
			assert.deepEqual(a, answers[0]);
			assert.equal(a.errorCode, 'SIGN_IN_FAILED');
			assert.equal(a.error, '');
		}
	});

	test('the PeerId in a proof is the one of the connection', async () => {
		// The ask names the consumer, and the other node sends it.
		const connection = await connect(otherNode);
		const { answer } = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
	});

	test('a wrong last proof fails, and uses the pending sign-in up', async () => {
		const connection = await connect();
		const asked = await askSignIn(connection, grant, { consumerPeerId: me() });
		const statement = await statementOf(key, me());
		const wrong = await finishSignIn(connection, grant, asked, statement, (r) => ({
			...r,
			proof: randomBytes(32)
		}));
		assert.equal(wrong.answer.errorCode, 'SIGN_IN_FAILED');
		const right = await finishSignIn(connection, grant, asked, statement);
		assert.equal(right.answer.errorCode, 'SIGN_IN_FAILED');
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
	});

	test('a sign-in that is sent again opens nothing: on its connection, on another, from another peer', async () => {
		const connection = await connect();
		const asked = await askSignIn(connection, grant, { consumerPeerId: me() });
		const statement = await statementOf(key, me());
		const done = await finishSignIn(connection, grant, asked, statement);
		assert.equal(done.answer.status, 'GRANTED');
		const again = (await send(connection, { signIn: done.request })).signIn;
		assert.equal(again.errorCode, 'SIGN_IN_FAILED');
		const second = await connect();
		assert.equal((await send(second, { signIn: done.request })).signIn.errorCode, 'SIGN_IN_FAILED');
		assert.equal((await command(second, 'status')).errorCode, 'PAIRING_REQUIRED');
		// Both messages, replayed by another peer.
		const other = await connect(otherNode);
		assert.equal((await send(other, { signIn: asked.request })).signIn.errorCode, 'SIGN_IN_FAILED');
		assert.equal((await send(other, { signIn: done.request })).signIn.errorCode, 'SIGN_IN_FAILED');
		// The first message on a new connection gets a new nonce, so the old last proof is of no use.
		const third = await connect();
		const fresh = (await send(third, { signIn: asked.request })).signIn;
		assert.equal(fresh.status, 'PENDING');
		const mixed = { ...done.request, signInId: fresh.signInId };
		assert.equal((await send(third, { signIn: mixed })).signIn.errorCode, 'SIGN_IN_FAILED');
	});

	test('a pending sign-in belongs to its connection', async () => {
		const first = await connect();
		const asked = await askSignIn(first, grant, { consumerPeerId: me() });
		const { answer } = await finishSignIn(
			await connect(),
			grant,
			asked,
			await statementOf(key, me())
		);
		assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
	});

	test('the statement: for this PeerId, now, for a day at most, by a passkey that verified its user', async () => {
		const at = Math.floor(Date.now() / 1000);
		const app = await appKey();
		const raw = await statementOf(/** @type {any} */ ({ did: key.did, assert: app.sign }), me());
		/** @type {[string, any][]} */
		const refused = [
			['another PeerId', await statementOf(key, otherNode.peerId.toString())],
			['expired', await statementOf(key, me(), { issuedAt: at - 100, expiresAt: at - 10 })],
			['issued ahead', await statementOf(key, me(), { issuedAt: at + 600 })],
			['too long', await statementOf(key, me(), { expiresAt: at + 86_500 })],
			['without UV', await statementOf(key, me(), { flags: UP })],
			['RAW', raw],
			['another DID beside it', { ...(await statementOf(key, me())), did: app.did }]
		];
		for (const [name, statement] of refused) {
			const connection = await connect();
			const answer = await signInByHand(connection, grant, { statement });
			assert.equal(answer.errorCode, 'STATEMENT_REFUSED', name);
			assert.ok(Math.abs(Number(answer.providerTime) - at) < 30, name);
			assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED', name);
			await connection.close();
		}
		assert.equal(s.provider.sessions().length, 0);
	});

	test('another DID, with a good statement of its own, does not open the grant', async () => {
		const connection = await connect();
		const answer = await signInByHand(connection, grant, { by: await passkey() });
		assert.equal(answer.errorCode, 'DID_MISMATCH');
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
	});

	test('five failures on a connection, then RATE_LIMITED whatever is asked, for a minute', async () => {
		const connection = await connect();
		const wrong = { ...grant, secret: randomBytes(32) };
		for (let i = 0; i < 5; i++) {
			const { answer } = await askSignIn(connection, wrong, { consumerPeerId: me() });
			assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
		}
		const right = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(right.answer.errorCode, 'RATE_LIMITED');
		assert.ok(Number(right.answer.retryAfterMs) > 0);
		const unknown = await askSignIn(
			connection,
			{ grantId: 'AAAAAAAAAAAAAAAAAAAAAA', secret: grant.secret },
			{ consumerPeerId: me() }
		);
		assert.equal(unknown.answer.errorCode, 'RATE_LIMITED');
		// The count is the connection's, not the grant's.
		assert.equal((await signInByHand(await connect(), grant)).status, 'GRANTED');
		s.clock.ahead = 61_000;
		assert.equal((await signInByHand(connection, grant)).status, 'GRANTED');
	});

	test('… and requests at the same time do not get around it', async () => {
		const connection = await connect();
		const wrong = { ...grant, secret: randomBytes(32) };
		// 8 streams at a time is what a provider takes.
		await Promise.all(
			Array.from({ length: 8 }, () => askSignIn(connection, wrong, { consumerPeerId: me() }))
		);
		const { answer } = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(answer.errorCode, 'RATE_LIMITED');
	});

	test('… what is refused after proofC counts too, and what the limit itself refuses does not', async () => {
		const connection = await connect();
		const stranger = await passkey();
		const code = async (/** @type {any} */ options) =>
			(await signInByHand(connection, grant, options)).errorCode;
		assert.equal(await code({ by: stranger }), 'DID_MISMATCH');
		s.clock.ahead = 10_000;
		const old = { statement: await statementOf(key, me(), { flags: UP }) };
		for (let i = 0; i < 4; i++) assert.equal(await code(old), 'STATEMENT_REFUSED');
		// Until fewer than five lie within the last minute: that is when the first one is over.
		for (let i = 0; i < 8; i++) {
			const { answer } = await askSignIn(connection, grant, { consumerPeerId: me() });
			assert.equal(answer.errorCode, 'RATE_LIMITED');
			const ms = Number(answer.retryAfterMs);
			assert.ok(ms > 45_000 && ms <= 50_000, String(ms));
		}
		s.clock.ahead = 61_000;
		assert.equal((await signInByHand(connection, grant)).status, 'GRANTED');
	});

	test('… and it leaves a pending sign-in as it is', async () => {
		const connection = await connect();
		const wrong = { ...grant, secret: randomBytes(32) };
		const refusedAsk = async () =>
			(await askSignIn(connection, wrong, { consumerPeerId: me() })).answer.errorCode;
		for (let i = 0; i < 4; i++) assert.equal(await refusedAsk(), 'SIGN_IN_FAILED');
		const asked = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(asked.answer.status, 'PENDING');
		assert.equal(await refusedAsk(), 'SIGN_IN_FAILED');
		const statement = await statementOf(key, me());
		const limited = await finishSignIn(connection, grant, asked, statement);
		assert.equal(limited.answer.errorCode, 'RATE_LIMITED');
		s.clock.ahead = 61_000;
		const { answer } = await finishSignIn(connection, grant, asked, statement);
		assert.equal(answer.status, 'GRANTED');
	});

	test('sign-ins of one grant are slowed down: thirty that were granted in a minute', async () => {
		const connection = await connect();
		const statement = await statementOf(key, me());
		for (let i = 0; i < 30; i++) {
			const { status } = await signInByHand(connection, grant, { statement });
			assert.equal(status, 'GRANTED', `sign-in ${i + 1}`);
		}
		const answer = await signInByHand(connection, grant, { statement });
		assert.equal(answer.errorCode, 'RATE_LIMITED');
		assert.ok(Number(answer.retryAfterMs) > 0 && Number(answer.retryAfterMs) <= 60_000);
		// The session it had stays as it was.
		assert.equal((await command(connection, 'status')).success, true);
		// It is the last check: who does not open the grant does not learn of it.
		const stranger = await passkey();
		assert.equal(
			(await signInByHand(connection, grant, { by: stranger })).errorCode,
			'DID_MISMATCH'
		);
		// A refusal by it counts for the connection: with this one five.
		for (let i = 0; i < 3; i++) await signInByHand(connection, grant, { statement });
		const { answer: first } = await askSignIn(connection, grant, { consumerPeerId: me() });
		assert.equal(first.errorCode, 'RATE_LIMITED');
		s.clock.ahead = 61_000;
		assert.equal((await signInByHand(connection, grant, { statement })).status, 'GRANTED');
	});

	test('… which a holder of the secret alone cannot spend', async () => {
		const stranger = await passkey();
		for (let i = 0; i < 8; i++) {
			const connection = await connect();
			for (let j = 0; j < 5; j++) {
				const { errorCode } = await signInByHand(connection, grant, { by: stranger });
				assert.equal(errorCode, 'DID_MISMATCH');
			}
			await connection.close();
		}
		assert.equal((await signInByHand(await connect(), grant)).status, 'GRANTED');
	});

	test('one session per connection: another grant takes its place, a sign-in that fails does not', async () => {
		const readOnly = await pairByHand(s.provider, { scopes: [READ] });
		const connection = await connect();
		await signInByHand(connection, grant);
		assert.equal((await command(connection, 'create-eigenbeleg')).success, true);
		const failed = await signInByHand(connection, { ...readOnly, secret: randomBytes(32) });
		assert.equal(failed.errorCode, 'SIGN_IN_FAILED');
		assert.equal((await command(connection, 'create-eigenbeleg')).success, true);
		assert.equal((await signInByHand(connection, readOnly)).status, 'GRANTED');
		assert.equal((await command(connection, 'create-eigenbeleg')).errorCode, 'SCOPE_MISSING');
		assert.equal((await command(connection, 'status')).success, true);
		assert.equal(s.provider.sessions().length, 1);
	});

	test('a session ends with its statement; a new sign-in on the same connection carries on', async () => {
		const at = Math.floor(Date.now() / 1000);
		const connection = await connect();
		const short = await statementOf(key, me(), { expiresAt: at + 300 });
		assert.equal((await signInByHand(connection, grant, { statement: short })).status, 'GRANTED');
		s.clock.ahead = 299_000;
		assert.equal((await command(connection, 'status')).success, true);
		s.clock.ahead = 302_000;
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		assert.equal((await signInByHand(connection, grant)).status, 'GRANTED');
		assert.equal((await command(connection, 'status')).success, true);
	});

	test('revoking ends every session and what was pending, at once', async () => {
		const first = await connect();
		const second = await connect();
		await signInByHand(first, grant);
		await signInByHand(second, grant);
		const third = await connect();
		const asked = await askSignIn(third, grant, { consumerPeerId: me() });
		assert.equal(asked.answer.status, 'PENDING');
		await s.provider.revoke(grant.grantId);
		assert.equal(s.provider.sessions().length, 0);
		for (const c of [first, second]) {
			assert.equal((await command(c, 'status')).errorCode, 'PAIRING_REQUIRED');
		}
		const { answer } = await finishSignIn(third, grant, asked, await statementOf(key, me()));
		assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
		assert.equal((await signInByHand(first, grant)).errorCode, 'SIGN_IN_FAILED');
	});

	test('a grant that goes from a shared store ends its sessions with the next command', async () => {
		const connection = await connect();
		await signInByHand(connection, grant);
		await s.store.grants.delete(grant.grantId); // on another device of the provider's user
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		assert.equal(s.provider.sessions().length, 0);
	});

	test('unpairing takes a session of that grant; without one it is as for an unknown grant', async () => {
		const other = await pairByHand(s.provider);
		const unpair = async (/** @type {any} */ c, /** @type {string} */ grantId) =>
			(await send(c, { unpair: { grantId } })).unpair;
		const connection = await connect();
		const unknown = await unpair(connection, 'AAAAAAAAAAAAAAAAAAAAAA');
		assert.equal(unknown.success, false);
		assert.equal(unknown.errorCode, 'INVALID_ARGUMENTS');
		// The PeerId that paired, without a session; and with a session of another grant.
		assert.deepEqual(await unpair(connection, grant.grantId), unknown);
		await signInByHand(connection, other);
		assert.deepEqual(await unpair(connection, grant.grantId), unknown);
		assert.equal((await s.provider.grants()).length, 2);

		const second = await connect();
		await signInByHand(second, grant);
		await signInByHand(connection, grant);
		assert.equal((await unpair(connection, grant.grantId)).success, true);
		assert.deepEqual(
			(await s.provider.grants()).map((g) => g.grantId),
			[other.grantId]
		);
		assert.equal(s.provider.sessions().length, 0, 'also the session of the other connection');
		assert.equal((await command(second, 'status')).errorCode, 'PAIRING_REQUIRED');
	});

	test('request ids belong to the grant: a repeat from a new PeerId does not run twice', async () => {
		const first = await connect();
		await signInByHand(first, grant);
		const before = s.seen.runs;
		const one = await command(first, 'create-eigenbeleg', {}, 'the-same-request');
		await first.close();
		const second = await connect(otherNode);
		await signInByHand(second, grant, { from: otherNode });
		const two = await command(second, 'create-eigenbeleg', {}, 'the-same-request');
		assert.equal(two.data, one.data);
		assert.equal(s.seen.runs, before + 1);
		// Another grant has request ids of its own, also from the same connection.
		await signInByHand(second, await pairByHand(s.provider), { from: otherNode });
		const three = await command(second, 'create-eigenbeleg', {}, 'the-same-request');
		assert.notEqual(three.data, one.data);
	});

	test('the secret is in the store and nowhere else', async () => {
		const connection = await connect();
		await signInByHand(connection, grant);
		await command(connection, 'status');
		await s.provider.revoke(grant.grantId);
		const secret = toHex(grant.secret);
		const listed = await s.provider.grants();
		const shown = JSON.stringify([listed, s.provider.sessions(), s.seen.events, s.seen.contexts]);
		assert.ok(s.seen.contexts[0].grant.grantId === grant.grantId);
		assert.ok(!shown.includes(secret) && !shown.includes('secretHex'));
		for (const { detail } of s.seen.events) assert.ok(!('secretHex' in detail));
	});

	test('the list of grants tells when a grant was last signed in to', async () => {
		assert.equal((await s.provider.grants())[0].lastSignInAt, 0);
		await signInByHand(await connect(), grant);
		assert.ok(/** @type {number} */ ((await s.provider.grants())[0].lastSignInAt) > 0);
		assert.equal((await s.provider.grants())[0].consumerPeerId, '', 'it belongs to no PeerId');
	});
});

describe('a provider that offers sign-in: limits and expiry', () => {
	test('sessions per grant: the one unused for the longest time goes', async () => {
		const { provider } = serve({ sessionsPerGrant: 2 });
		await provider.start();
		const grant = await pairByHand(provider);
		const other = await pairByHand(provider);
		const [a, b, c, d] = [await connect(), await connect(), await connect(), await connect()];
		await signInByHand(d, other);
		await signInByHand(a, grant);
		await signInByHand(b, grant);
		await new Promise((r) => setTimeout(r, 5));
		await command(a, 'status'); // now b was unused for longer
		await new Promise((r) => setTimeout(r, 5));
		await signInByHand(c, grant);
		assert.equal((await command(b, 'status')).errorCode, 'PAIRING_REQUIRED');
		assert.equal((await command(a, 'status')).success, true);
		assert.equal((await command(c, 'status')).success, true);
		assert.equal((await command(d, 'status')).success, true, 'the limit is per grant');
		// Pending sign-ins have as many places, and the oldest goes.
		const pending = [];
		for (const connection of [await connect(), await connect(), await connect()]) {
			pending.push([connection, await askSignIn(connection, grant, { consumerPeerId: me() })]);
		}
		const statement = await statementOf(key, me());
		const answers = [];
		for (const [connection, asked] of pending) {
			answers.push((await finishSignIn(connection, grant, asked, statement)).answer.status);
		}
		assert.deepEqual(answers, ['DENIED', 'GRANTED', 'GRANTED']);
		await provider.stop();
		assert.equal(provider.sessions().length, 0, 'a new start has no session');
	});

	test('an expired grant: said after the last proof, on a live session too; removed after 30 days', async () => {
		const s = serve({ grantLifetimeMs: 60_000 });
		await s.provider.start();
		const grant = await pairByHand(s.provider);
		const connection = await connect();
		await signInByHand(connection, grant);
		s.clock.ahead = 61_000;
		assert.equal((await command(connection, 'status')).errorCode, 'GRANT_EXPIRED');
		assert.equal(s.provider.sessions().length, 0, 'its session ended with it');
		assert.equal(
			(await send(connection, { unpair: { grantId: grant.grantId } })).unpair.success,
			false
		);
		const second = await connect();
		const asked = await askSignIn(second, grant, { consumerPeerId: me() });
		assert.equal(asked.answer.status, 'PENDING', 'the first answer does not tell');
		const { answer } = await finishSignIn(second, grant, asked, await statementOf(key, me()));
		assert.equal(answer.errorCode, 'GRANT_EXPIRED');
		await s.provider.stop();
		await s.provider.start();
		assert.equal((await s.provider.grants()).length, 1, 'it can still be named for a while');
		await s.provider.stop();
		s.clock.ahead = 31 * 24 * 3600 * 1000;
		await s.provider.start();
		assert.equal((await s.provider.grants()).length, 0);
		await s.provider.stop();
	});
});

describe('a provider that offers sign-in: pairing', () => {
	/** @type {ReturnType<typeof serve>} */ let s;
	beforeEach(async () => {
		s = serve();
		await s.provider.start();
		return undefined;
	});
	/** @param {any} t */
	const stopAfter = (t) => t.after(() => s.provider.stop());

	/** @param {any} pair @param {any} [from] */
	const ask = async (pair, from = consumerNode) => (await send(await connect(from), { pair })).pair;

	test('without `signIn`: PAIRING_DISABLED before the invitation is looked at', async (t) => {
		stopAfter(t);
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
		const { pair } = await invitationRequest(providerNode, uri, {
			consumerPeerId: me(),
			key,
			signIn: false
		});
		for (let i = 0; i < 6; i++) {
			const answer = await ask(pair);
			assert.equal(answer.errorCode, 'PAIRING_DISABLED');
			assert.equal(answer.error, 'This app needs an update before it can pair here.');
		}
		const inv = /** @type {any} */ (await s.store.invitations.get(invitationId));
		assert.equal(inv.state, 'open');
		assert.equal(inv.failures, 0);
		s.provider.openPairingWindow();
		const inBand = await ask({
			extensionId: 'invoice',
			scopes: [READ],
			commitment: randomBytes(32)
		});
		assert.equal(inBand.errorCode, 'PAIRING_DISABLED');
	});

	test('without a DID, or with one that cannot make a statement: DID_REQUIRED', async (t) => {
		stopAfter(t);
		const { uri } = await s.provider.createInvitation({ scopes: [READ] });
		const none = await invitationRequest(providerNode, uri, { consumerPeerId: me() });
		assert.equal((await ask(none.pair)).errorCode, 'DID_REQUIRED');
		const app = await appKey();
		const raw = await invitationRequest(providerNode, uri, {
			consumerPeerId: me(),
			key: app,
			didProof: app.sign
		});
		assert.equal((await ask(raw.pair)).errorCode, 'DID_REQUIRED');
		assert.equal((await s.provider.grants()).length, 0);
	});

	test('an extension that allows RAW statements: a key in the app pairs and signs in', async () => {
		await s.provider.stop();
		s = serve({ allowRawStatement: true });
		await s.provider.start();
		const app = await appKey();
		const by = { did: app.did, assert: app.sign };
		const grant = await pairByHand(s.provider, { by });
		const connection = await connect();
		assert.equal((await signInByHand(connection, grant, { by })).status, 'GRANTED');
		assert.equal((await command(connection, 'status')).success, true);
		await s.provider.stop();
	});

	test('a lost GRANTED is repeated for two minutes, to its own request and PeerId only', async (t) => {
		stopAfter(t);
		const { uri } = await s.provider.createInvitation({ scopes: [READ] });
		const { pair } = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
		const first = await ask(pair);
		assert.equal(first.status, 'GRANTED');
		const again = await ask({ ...pair, timestamp: BigInt(Date.now() + 5000) });
		assert.deepEqual(again, first);
		assert.equal((await s.provider.grants()).length, 1);
		// anything else gets what a used invitation gets
		assert.equal((await ask({ ...pair, label: 'Another' })).errorCode, 'INVITATION_USED');
		assert.equal((await ask(pair, otherNode)).errorCode, 'INVITATION_USED');
		s.clock.ahead = 121_000;
		assert.equal((await ask(pair)).errorCode, 'INVITATION_USED');
	});

	test('… and no longer than until the first sign-in, or a revocation', async (t) => {
		stopAfter(t);
		for (const end of ['sign-in', 'revoke']) {
			const { uri } = await s.provider.createInvitation({ scopes: [READ] });
			const { pair } = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
			const grant = held(await ask(pair));
			assert.equal((await ask(pair)).status, 'GRANTED');
			if (end === 'sign-in') {
				assert.equal((await signInByHand(await connect(), grant)).status, 'GRANTED');
			} else await s.provider.revoke(grant.grantId);
			assert.equal((await ask(pair)).errorCode, 'INVITATION_USED', end);
		}
	});

	test('naming a grant: refused with one code, checked again at the approval', async (t) => {
		stopAfter(t);
		const grant = await pairByHand(s.provider);
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
		const named = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
		const proof = await replaceProof(grant.secret, named.transcript);
		const fields = { replaceGrantId: grant.grantId, replaceProof: proof };
		// a wrong proof; a grant nobody holds
		for (const more of [
			{ ...fields, replaceProof: randomBytes(32) },
			{ ...fields, replaceGrantId: 'AAAAAAAAAAAAAAAAAAAAAA' }
		]) {
			assert.equal((await ask({ ...named.pair, ...more })).errorCode, 'REPLACE_REFUSED');
		}
		// another DID, with the right secret
		const thief = await passkey();
		const theirs = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key: thief });
		const stolen = {
			replaceGrantId: grant.grantId,
			replaceProof: await replaceProof(grant.secret, theirs.transcript)
		};
		assert.equal((await ask({ ...theirs.pair, ...stolen })).errorCode, 'REPLACE_REFUSED');
		const inv = /** @type {any} */ (await s.store.invitations.get(invitationId));
		assert.equal(inv.state, 'open');
		assert.equal(inv.failures, 3);
		// It is never granted at once, also where invitations are not confirmed.
		const right = { ...named.pair, ...fields };
		assert.equal((await ask(right)).status, 'PENDING');
		const { detail } = s.seen.events.findLast((e) => e.type === 'pairing:pending');
		assert.equal(detail.replaces, grant.grantId);
		await s.provider.revoke(grant.grantId);
		await assert.rejects(s.provider.approve(invitationId, { code: detail.sas }), (e) => {
			assert.ok(e instanceof UcepError);
			assert.equal(e.code, 'REPLACE_REFUSED');
			return true;
		});
		assert.equal((await ask(right)).errorCode, 'REPLACE_REFUSED');
		assert.equal((await s.provider.grants()).length, 0);
	});
});

describe('the human decides about what was shown', () => {
	test('a pending pairing cannot be changed: not its DID, scopes or label, nor the grant it names', async () => {
		const s = serve({ confirmInvitations: true });
		await s.provider.start();
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ, CREATE] });
		const thief = await passkey();
		const request = (/** @type {any} */ options) =>
			invitationRequest(providerNode, uri, { consumerPeerId: me(), key, ...options });
		const ask = async (/** @type {any} */ pair) => (await send(await connect(), { pair })).pair;
		const shown = await request({});
		assert.equal((await ask(shown.pair)).status, 'PENDING');
		const { detail } = s.seen.events.findLast((e) => e.type === 'pairing:pending');
		for (const changed of [
			await request({ key: thief }),
			await request({ label: 'Another app' }),
			await request({ more: { replaceGrantId: 'made-up', replaceProof: randomBytes(32) } })
		]) {
			assert.equal((await ask(changed.pair)).errorCode, 'INVITATION_USED');
		}
		// Nor is a new proof of the same DID a repeat: every field but `timestamp` is equal in one.
		assert.equal((await ask((await request({})).pair)).errorCode, 'INVITATION_USED');
		const repeat = { ...shown.pair, timestamp: BigInt(Date.now() + 5000) };
		assert.equal((await ask(repeat)).status, 'PENDING');
		const inv = /** @type {any} */ (await s.store.invitations.get(invitationId));
		assert.equal(inv.failures, 0, 'none of them is a failed request');
		const grant = await s.provider.approve(invitationId, { code: detail.sas });
		assert.equal(grant?.did, key.did);
		assert.equal((await ask(repeat)).grantId, grant?.grantId);
		assert.equal(s.seen.events.filter((e) => e.type === 'pairing:pending').length, 1);
		await s.provider.stop();
	});

	test('a pairing that was declined stays so, whatever the next request or the app asks', async () => {
		const s = serve();
		await s.provider.start();
		const grant = await pairByHand(s.provider);
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
		const plain = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
		const named = {
			...plain.pair,
			replaceGrantId: grant.grantId,
			replaceProof: await replaceProof(grant.secret, plain.transcript)
		};
		const ask = async (/** @type {any} */ pair) => (await send(await connect(), { pair })).pair;
		assert.equal((await ask(named)).status, 'PENDING');
		const { sas } = s.seen.events.findLast((e) => e.type === 'pairing:pending').detail;
		await s.provider.deny(invitationId);
		await assert.rejects(s.provider.approve(invitationId, { code: sas }));
		// Without the name this invitation would grant at once.
		assert.equal((await ask(plain.pair)).errorCode, 'INVITATION_USED');
		assert.equal((await ask(named)).errorCode, 'PAIRING_DENIED');
		assert.equal((await s.provider.grants()).length, 1);
		await s.provider.stop();
	});

	test('a command that runs while its grant is replaced runs once, for both grants', async () => {
		let runs = 0;
		/** @type {(v: unknown) => void} */ let release = () => {};
		const gate = new Promise((r) => (release = r));
		const s = serve({
			commands: {
				'create-eigenbeleg': {
					scope: CREATE,
					idempotent: true,
					handler: async () => {
						const number = ++runs;
						await gate;
						return { number };
					}
				}
			}
		});
		await s.provider.start();
		const old = await pairByHand(s.provider);
		const first = await connect();
		await signInByHand(first, old);
		const running = command(first, 'create-eigenbeleg', {}, 'one-request');
		await until(() => runs === 1);
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [CREATE] });
		const { pair, transcript } = await invitationRequest(providerNode, uri, {
			consumerPeerId: me(),
			key
		});
		const named = {
			...pair,
			replaceGrantId: old.grantId,
			replaceProof: await replaceProof(old.secret, transcript)
		};
		assert.equal((await send(await connect(), { pair: named })).pair.status, 'PENDING');
		const { sas } = s.seen.events.findLast((e) => e.type === 'pairing:pending').detail;
		await s.provider.approve(invitationId, { code: sas });
		const grant = held((await send(await connect(), { pair: named })).pair);
		const second = await connect();
		assert.equal((await signInByHand(second, grant)).status, 'GRANTED');
		const during = command(second, 'create-eigenbeleg', {}, 'one-request');
		release(undefined);
		assert.equal((await during).data, (await running).data);
		const later = await command(second, 'create-eigenbeleg', {}, 'one-request');
		assert.equal(later.data, (await running).data);
		assert.equal(runs, 1);
		await s.provider.stop();
	});

	test('… when it is idempotent, and only where the new grant has its scope', async () => {
		/** @type {Record<string, number>} */ const runs = { create: 0, note: 0 };
		/** @type {(v: unknown) => void} */ let release = () => {};
		const gate = new Promise((r) => (release = r));
		const slowly = (/** @type {string} */ name) => async () => {
			const number = ++runs[name];
			await gate;
			return { number };
		};
		const s = serve({
			commands: {
				create: { scope: CREATE, idempotent: true, handler: slowly('create') },
				note: { scope: READ, handler: slowly('note') }
			}
		});
		await s.provider.start();
		const old = await pairByHand(s.provider);
		const first = await connect();
		await signInByHand(first, old);
		const creating = command(first, 'create', {}, 'request-1');
		const noting = command(first, 'note', {}, 'request-2');
		await until(() => runs.create === 1 && runs.note === 1);
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
		const { pair, transcript } = await invitationRequest(providerNode, uri, {
			consumerPeerId: me(),
			key
		});
		const named = {
			...pair,
			replaceGrantId: old.grantId,
			replaceProof: await replaceProof(old.secret, transcript)
		};
		await send(await connect(), { pair: named });
		const { sas } = s.seen.events.findLast((e) => e.type === 'pairing:pending').detail;
		await s.provider.approve(invitationId, { code: sas });
		const grant = held((await send(await connect(), { pair: named })).pair);
		const second = await connect();
		assert.equal((await signInByHand(second, grant)).status, 'GRANTED');
		// The new grant has no scope for it: neither while it runs nor afterwards.
		const without = async () => (await command(second, 'create', {}, 'request-1')).errorCode;
		assert.equal(await without(), 'SCOPE_MISSING');
		const again = command(second, 'note', {}, 'request-2');
		await until(() => runs.note === 2);
		release(undefined);
		// Both finish, although their grant is gone.
		assert.deepEqual(JSON.parse((await creating).data), { number: 1 });
		assert.deepEqual(JSON.parse((await noting).data), { number: 1 });
		assert.deepEqual(JSON.parse((await again).data), { number: 2 }, 'not idempotent: runs again');
		assert.equal(await without(), 'SCOPE_MISSING');
		assert.equal(runs.create, 1);
		await s.provider.stop();
	});
});

describe('two pairings that name one grant', () => {
	test('the first that is granted replaces it, the other is refused, also when both are approved at once', async () => {
		// A store that takes its time, as one on a disk does.
		const slow = () => {
			const store = memoryStore();
			const wait = () => new Promise((r) => setTimeout(r, 2));
			return {
				get: async (/** @type {string} */ k) => (await wait(), store.get(k)),
				set: async (/** @type {string} */ k, /** @type {any} */ v) => (
					await wait(),
					store.set(k, v)
				),
				delete: async (/** @type {string} */ k) => (await wait(), store.delete(k)),
				values: async () => (await wait(), store.values())
			};
		};
		const s = serve({ store: { grants: slow(), invitations: slow() } });
		await s.provider.start();
		const grant = await pairByHand(s.provider);
		const pending = [];
		for (let i = 0; i < 2; i++) {
			const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
			const { pair, transcript } = await invitationRequest(providerNode, uri, {
				consumerPeerId: me(),
				key
			});
			const named = {
				...pair,
				replaceGrantId: grant.grantId,
				replaceProof: await replaceProof(grant.secret, transcript)
			};
			assert.equal((await send(await connect(), { pair: named })).pair.status, 'PENDING');
			const { sas } = s.seen.events.findLast((e) => e.type === 'pairing:pending').detail;
			pending.push({ invitationId, sas, named });
		}
		const results = await Promise.allSettled(
			pending.map((p) => s.provider.approve(p.invitationId, { code: p.sas }))
		);
		assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
		assert.equal((await s.provider.grants()).length, 1);
		const answers = [];
		for (const p of pending) answers.push((await send(await connect(), { pair: p.named })).pair);
		assert.deepEqual(answers.map((x) => x.errorCode).sort(), [
			'ERROR_UNSPECIFIED',
			'REPLACE_REFUSED'
		]);
		await s.provider.stop();
	});
});

describe('an approval that comes late', () => {
	/** A pairing that waits for the human. */
	async function waiting() {
		const s = serve({ confirmInvitations: true });
		await s.provider.start();
		const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
		const { pair } = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
		const ask = async () => (await send(await connect(), { pair })).pair;
		assert.equal((await ask()).status, 'PENDING');
		const { sas } = s.seen.events.findLast((e) => e.type === 'pairing:pending').detail;
		return { ...s, ask, approve: () => s.provider.approve(invitationId, { code: sas }) };
	}

	test('while the app asks: the grant is there at once', async () => {
		const s = await waiting();
		const grant = await s.approve();
		assert.equal((await s.provider.grants())[0].grantId, grant?.grantId);
		assert.equal((await s.ask()).grantId, grant?.grantId);
		await s.provider.stop();
	});

	test('when the app has not asked for minutes: no grant until it asks again, within two minutes', async () => {
		for (const [later, answer] of /** @type {[number, string][]} */ ([
			[119_000, 'GRANTED'],
			[121_000, 'DENIED']
		])) {
			const s = await waiting();
			s.clock.ahead = 180_000;
			assert.equal(await s.approve(), undefined);
			assert.deepEqual(await s.provider.grants(), []);
			s.clock.ahead += later;
			const got = await s.ask();
			assert.equal(got.status, answer);
			if (answer === 'DENIED') assert.equal(got.errorCode, 'INVITATION_USED');
			assert.equal((await s.provider.grants()).length, answer === 'GRANTED' ? 1 : 0);
			// The time counts from the approval, not from the first answer.
			s.clock.ahead += 2_000;
			assert.equal((await s.ask()).errorCode, 'INVITATION_USED');
			await s.provider.stop();
		}
	});

	test('after the end of the invitation: refused', async () => {
		const s = await waiting();
		s.clock.ahead = 601_000;
		await assert.rejects(
			s.approve(),
			(e) => e instanceof UcepError && e.code === 'INVITATION_EXPIRED'
		);
		assert.deepEqual(await s.provider.grants(), []);
		assert.equal((await s.ask()).errorCode, 'INVITATION_EXPIRED');
		await s.provider.stop();
	});
});

describe('the change of a provider', () => {
	test('grants of the old kind go when it begins to offer sign-in; those with a secret open nothing without it', async () => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const old = serve({ signIn: false, store });
		await old.provider.start();
		const { uri } = await old.provider.createInvitation({ scopes: [READ] });
		const { pair } = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
		const connection = await connect();
		const granted = (await send(connection, { pair })).pair;
		assert.equal(granted.status, 'GRANTED');
		assert.equal(granted.grantSecret?.length ?? 0, 0, 'no secret outside the mode');
		assert.equal((await command(connection, 'status')).success, true);
		// It answers every sign-in the same way.
		const none = await askSignIn(connection, held({ ...granted, grantSecret: randomBytes(32) }), {
			consumerPeerId: me()
		});
		assert.equal(none.answer.errorCode, 'SIGN_IN_FAILED');
		await old.provider.stop();

		const mode = serve({ store });
		await mode.provider.start();
		assert.equal((await mode.provider.grants()).length, 0);
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		const grant = await pairByHand(mode.provider);
		await signInByHand(connection, grant);
		assert.equal((await command(connection, 'status')).success, true);
		await mode.provider.stop();

		const back = serve({ signIn: false, store });
		await back.provider.start();
		assert.equal((await command(connection, 'status')).errorCode, 'PAIRING_REQUIRED');
		assert.equal(
			(await send(connection, { unpair: { grantId: grant.grantId } })).unpair.success,
			false
		);
		await back.provider.stop();
	});
});
