// SPDX-License-Identifier: MIT
// Signing in with the library on both sides (ucep-auth.md §6.3 to §6.5):
// two and three libp2p nodes over the in-memory transport. A grant works from
// any connection and any PeerId with its DID and its secret, and nothing is
// sent to a peer that did not prove it. All data made up.
import { afterEach, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';

import {
	UcepError,
	createConsumer,
	createProvider,
	encodeProviderLink,
	memoryStore
} from '../src/index.js';
import { fromHex, randomBytes } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
	READ,
	UP,
	askSignIn,
	finishSignIn,
	keyOf,
	node,
	passkey,
	shortWaits,
	statementOf,
	until
} from './helpers/sign-in.js';

/** @type {any[]} */ let nodes;
/** @type {Awaited<ReturnType<typeof passkey>>} */ let key;
/** @type {any} */ let providerNode;
/** @type {any} */ let consumerNode;
/** @type {ReturnType<typeof serve>} */ let s;
/** @type {ReturnType<typeof app>} */ let a;

/** @param {string} name @param {any} [options] */
const start = async (name, options) => {
	const n = await node(name, options);
	nodes.push(n);
	return n;
};

/** @param {any} libp2p @param {any} [options] */
function serve(libp2p, options = {}) {
	const store = options.store ?? { grants: memoryStore(), invitations: memoryStore() };
	/** @type {{ command: string, args: any, peerId: string }[]} */ const ran = [];
	const clock = { ahead: 0 };
	let number = 0;
	/** @param {string} command @param {any} result */
	const handler = (command, result) => (/** @type {any} */ ctx) => {
		ran.push({ command, args: ctx.argsJson, peerId: ctx.peerId });
		return typeof result === 'function' ? result() : result;
	};
	const provider = createProvider({
		libp2p,
		manifest: MANIFEST,
		signIn: true,
		now: () => Date.now() + clock.ahead,
		commands: {
			help: { handler: handler('help', { public: true }) },
			status: { scope: READ, handler: handler('status', { state: 'created' }) },
			'create-eigenbeleg': {
				scope: CREATE,
				idempotent: true,
				handler: handler('create-eigenbeleg', () => ({ number: ++number }))
			}
		},
		...options,
		store
	});
	return { provider, store, ran, clock };
}

/** A consumer with a passkey. @param {any} libp2p @param {any} [options] */
function app(libp2p, { by = key, store, ...options } = {}) {
	const stores = store ?? { grants: memoryStore(), statements: memoryStore() };
	/** @type {any[]} */ const signed = [];
	const consumer = createConsumer({
		libp2p,
		label: 'Belege (Test)',
		did: by.did,
		signDid: (hash) => by.assert(hash),
		signStatement: (hash, info) => {
			signed.push(info);
			return by.assert(hash);
		},
		store: stores,
		signInPauseMs: 10,
		...options
	});
	return { consumer, store: stores, signed };
}

/** @param {any} p @param {any} c @param {any} [options] */
async function pair(p, c, { scopes = [READ, CREATE], ...options } = {}) {
	const { uri } = await p.provider.createInvitation({ scopes });
	return c.consumer.pairWithInvitation(uri, options);
}

const peer = (/** @type {any} */ n = providerNode) => n.peerId.toString();

/** @param {string} code @param {any} [signIn] */
const refusal =
	(code, signIn = {}) =>
	(/** @type {any} */ e) => {
		assert.ok(e instanceof UcepError, String(e?.stack ?? e));
		assert.equal(e.code, code, e.stack);
		for (const [k, v] of Object.entries(signIn)) {
			assert.equal(/** @type {any} */ (e.signIn)?.[k], v, k);
		}
		return true;
	};

beforeEach(async () => {
	nodes = [];
	key = await passkey();
	providerNode = await start('provider');
	consumerNode = await start('consumer');
	s = serve(providerNode);
	await s.provider.start();
	a = app(consumerNode);
	await a.consumer.start();
});

afterEach(async () => {
	await Promise.all(nodes.map((n) => n.stop()));
});

describe('one statement, many sign-ins', () => {
	test('pair, sign in, call: the passkey is asked twice, and then not again that day', async () => {
		const grant = await pair(s, a);
		assert.equal(grant.signIn, true);
		assert.equal(grant.did, key.did);
		assert.equal(key.prompts, 2, 'the statement and the binding');
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		for (let i = 0; i < 3; i++) {
			await consumerNode.hangUp(providerNode.peerId);
			await until(() => s.provider.sessions().length === 0);
			assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
			assert.equal(s.provider.sessions().length, 1);
		}
		assert.equal(key.prompts, 2);
		assert.equal(a.signed.length, 1);
		assert.equal(a.signed[0].peerId, peer(consumerNode));
		assert.equal(a.signed[0].expiresAt - a.signed[0].issuedAt, 86_400);
	});

	test('nobody is asked outside a call that needs it', async () => {
		await a.consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		await a.consumer.call(peer(), 'invoice', 'help');
		await a.consumer.check(peer(), '/uc/extension/invoice/0.1.0');
		assert.equal(await a.consumer.signInReady(), null);
		assert.equal(key.prompts, 0);
		await a.consumer.prepareSignIn();
		assert.equal(key.prompts, 1);
		assert.ok(await a.consumer.signInReady());
		// A public command with a grant takes the provider's proof, and no statement.
		await pair(s, a);
		await a.consumer.forgetStatement();
		const before = key.prompts;
		await a.consumer.call(peer(), 'invoice', 'help');
		assert.equal(key.prompts, before);
		assert.equal(s.provider.sessions().length, 0);
	});

	test('calls at the same time share one prompt and one sign-in', async () => {
		await pair(s, a);
		await a.consumer.forgetStatement();
		await consumerNode.hangUp(providerNode.peerId);
		const before = key.prompts;
		let opened = 0;
		s.provider.events.addEventListener('session:opened', () => opened++);
		// One connection first, so that they all meet on it.
		await consumerNode.dial(providerNode.getMultiaddrs()[0]);
		const answers = await Promise.all(
			Array.from({ length: 6 }, () => a.consumer.call(peer(), 'invoice', 'status'))
		);
		assert.equal(answers.length, 6);
		assert.equal(key.prompts, before + 1);
		assert.equal(opened, 1);
	});

	test('a prompt the user declines fails the call, is not kept, and the next call asks again', async () => {
		await pair(s, a);
		await a.consumer.forgetStatement();
		const { assert: sign } = key;
		key.assert = async () => {
			throw new DOMException('declined', 'NotAllowedError');
		};
		await assert.rejects(a.consumer.call(peer(), 'invoice', 'status'), { name: 'NotAllowedError' });
		assert.equal(s.ran.length, 0);
		key.assert = sign;
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
	});

	test('a reload that keeps its key and its statement asks nobody; what it kept is only text', async () => {
		await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		const before = key.prompts;
		const kept = await a.store.statements.values();
		assert.deepEqual(JSON.parse(JSON.stringify(kept)), kept);
		await consumerNode.stop();
		const again = app(await start('reloaded', { privateKey: keyOf(consumerNode) }), {
			store: a.store
		});
		await again.consumer.start();
		// Not even the provider was met again: the grant's record knows where it was.
		assert.deepEqual(await again.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(key.prompts, before);
	});

	test('a passkey that does not verify its user is found out before the pairing', async () => {
		key.flags = UP;
		await assert.rejects(pair(s, a), refusal('STATEMENT_REFUSED', { rule: 'user-verification' }));
		assert.equal((await s.provider.grants()).length, 0);
		assert.equal(key.prompts, 1);
	});

	test('a provider with another time: the app is told both clocks, and nothing is signed for it', async () => {
		await pair(s, a);
		const before = key.prompts;
		s.clock.ahead = 2 * 86_400_000;
		await assert.rejects(a.consumer.call(peer(), 'invoice', 'status'), (e) => {
			refusal('STATEMENT_REFUSED', { proved: true })(e);
			const { providerTime, ownTime } = /** @type {any} */ (e).signIn;
			assert.ok(Math.abs(providerTime - ownTime - 2 * 86_400) < 30);
			return true;
		});
		assert.equal(key.prompts, before);
	});
});

describe('connections come and go', () => {
	test('a second connection signs in for itself before it is used', async () => {
		await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		const [first] = consumerNode.getConnections(providerNode.peerId);
		const second = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
		assert.notEqual(first.id, second.id);
		await first.close();
		await a.consumer.call(peer(), 'invoice', 'status');
		assert.equal(s.ran.filter((r) => r.command === 'status').length, 2);
		const sessions = a.consumer.sessions();
		assert.equal(sessions.length, 1);
		assert.equal(key.prompts, 2);
	});

	test('the provider ended the session: the same request signs in again and runs once', async () => {
		s.provider.stop();
		s = serve(providerNode, { sessionsPerGrant: 1 });
		await s.provider.start();
		await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		// Another device of the same user takes the only place.
		const other = app(await start('other-device'), {
			store: { grants: a.store.grants, statements: memoryStore() }
		});
		await other.consumer.start();
		await other.consumer.call(peer(), 'invoice', 'status');
		assert.equal(s.provider.sessions().length, 1);
		const made = await a.consumer.call(peer(), 'invoice', 'create-eigenbeleg', {});
		assert.equal(made.number, 1);
		assert.equal(s.ran.filter((r) => r.command === 'create-eigenbeleg').length, 1);
	});

	test('the connection closes under a sign-in: it starts again on the next one', async () => {
		await pair(s, a);
		const [connection] = consumerNode.getConnections(providerNode.peerId);
		const newStream = connection.newStream.bind(connection);
		let streams = 0;
		connection.newStream = async (/** @type {any[]} */ ...args) => {
			// The manifest and the first request go through, then the connection is gone.
			if (++streams === 3) await connection.close();
			return newStream(...args);
		};
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(connection.status, 'closed');
		assert.ok(streams >= 3);
		assert.equal(s.ran.length, 1);
	});

	test('a new PeerId with the same DID and secret: no new pairing, one new statement', async () => {
		await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'create-eigenbeleg', {}, { requestId: 'same-id' });
		const before = key.prompts;
		await consumerNode.stop();
		const again = app(await start('new-key'), { store: a.store });
		await again.consumer.start();
		assert.notEqual(peer(nodes.at(-1)), peer(consumerNode));
		const made = await again.consumer.call(
			peer(),
			'invoice',
			'create-eigenbeleg',
			{},
			{ requestId: 'same-id' }
		);
		assert.equal(made.number, 1, 'the grant remembers the request, not the PeerId');
		assert.equal(key.prompts, before + 1);
		assert.equal((await s.provider.grants()).length, 1);
	});

	test('the store alone, or the passkey alone, opens nothing', async () => {
		await pair(s, a);
		const thief = app(await start('thief'), {
			by: await passkey(),
			store: { grants: a.store.grants, statements: memoryStore() }
		});
		await thief.consumer.start();
		await assert.rejects(thief.consumer.call(peer(), 'invoice', 'status'), refusal('DID_MISMATCH'));
		const without = app(await start('without'));
		await without.consumer.start();
		await without.consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		await assert.rejects(
			without.consumer.call(peer(), 'invoice', 'status'),
			refusal('PAIRING_REQUIRED')
		);
		assert.equal(s.ran.length, 0);
	});
});

describe('knowing the provider', () => {
	/** A node with the provider's libp2p key, at the provider's place. @param {any} options */
	async function impostor(options) {
		const privateKey = keyOf(providerNode);
		const address = providerNode
			.getMultiaddrs()[0]
			.toString()
			.replace(/\/p2p\/.*$/, '');
		await providerNode.stop();
		await until(() => consumerNode.getConnections(providerNode.peerId).length === 0);
		const n = await start('impostor', { privateKey, address });
		assert.equal(peer(n), peer());
		const theirs = serve(n, options);
		await theirs.provider.start();
		return theirs;
	}

	test('a peer at its address that does not hold the grant gets no statement and no command', async () => {
		const grant = await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		const theirs = await impostor({});
		const before = key.prompts;
		for (const command of ['status', 'help']) {
			await assert.rejects(
				a.consumer.call(peer(), 'invoice', command, { secret: 'made-up' }),
				refusal('SIGN_IN_FAILED', { proved: false, grantId: grant.grantId })
			);
		}
		assert.deepEqual(theirs.ran, []);
		assert.equal(key.prompts, before);
		assert.equal((await a.consumer.grants()).length, 1, 'the record stays: nothing is known yet');
	});

	test('… nor one whose manifest offers no sign-in and calls every command public', async () => {
		await pair(s, a);
		/** @type {any[]} */ const got = [];
		const theirs = await impostor({
			signIn: false,
			commands: { status: { handler: (/** @type {any} */ c) => got.push(c) } }
		});
		await a.consumer.fetchManifest(peer(), '/uc/extension/invoice/0.1.0');
		const [entry] = await a.consumer.catalogue();
		assert.equal(entry.manifest.signIn, false);
		assert.equal(entry.manifestProved, false);
		await assert.rejects(
			a.consumer.call(peer(), 'invoice', 'status', { amount: 1 }),
			refusal('SIGN_IN_FAILED', { proved: false })
		);
		assert.deepEqual(got, []);
		// Nor does a pairing go back to the kind that is ending.
		await assert.rejects(pair(theirs, a), refusal('PAIRING_DISABLED'));
		theirs.provider.openPairingWindow();
		await assert.rejects(
			a.consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode: () => {} }),
			refusal('PAIRING_DISABLED')
		);
		assert.equal((await a.consumer.grants()).length, 1);
	});

	test('a revoked grant: the call says that the app there did not prove it, and starts no pairing', async () => {
		const grant = await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		await s.provider.revoke(grant.grantId);
		await assert.rejects(
			a.consumer.call(peer(), 'invoice', 'status'),
			refusal('SIGN_IN_FAILED', { proved: false })
		);
		assert.equal((await a.consumer.grants()).length, 1);
		assert.equal(await a.consumer.forgetGrant(grant.grantId), true);
		assert.deepEqual(await a.consumer.grants(), []);
	});

	test('a new address: a link and the same grant, no pairing; the old one is kept and tried', async () => {
		const grant = await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		// The provider starts with a new libp2p key and its old store.
		await providerNode.stop();
		const moved = await start('provider-moved');
		const now = serve(moved, { store: s.store });
		await now.provider.start();
		/** @type {any[]} */ const told = [];
		a.consumer.events.addEventListener('grant:address', (/** @type {any} */ e) =>
			told.push(e.detail)
		);
		const link = encodeProviderLink({
			peerId: peer(moved),
			addrs: [moved.getMultiaddrs()[0].toString()],
			extensionIds: ['invoice']
		});
		const before = key.prompts;
		const at = await a.consumer.addGrantAddress(grant.grantId, link);
		assert.equal(at.providerPeerId, peer(moved));
		assert.deepEqual(new Set(at.addresses.map((x) => x.peerId)), new Set([peer(), peer(moved)]));
		assert.equal(at.pairedPeerId, peer());
		assert.deepEqual(
			told.map((d) => d.peerId),
			[peer(moved)]
		);
		assert.ok(!JSON.stringify([at, told]).includes('secretHex'));
		// An app that still knows the old address only is brought to the new one.
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.deepEqual(await a.consumer.call(peer(moved), 'invoice', 'status'), { state: 'created' });
		assert.equal(key.prompts, before, 'a statement names no provider');
	});

	test('a link to another app adds no address, and it gets one grantId and nothing else', async () => {
		const grant = await pair(s, a);
		const other = await start('another-provider');
		const theirs = serve(other);
		await theirs.provider.start();
		await assert.rejects(
			a.consumer.addGrantAddress(grant.grantId, other.getMultiaddrs()[0].toString()),
			refusal('SIGN_IN_FAILED', { proved: false })
		);
		const [kept] = /** @type {any[]} */ (await a.consumer.grants());
		assert.deepEqual(
			kept.addresses.map((/** @type {any} */ x) => x.peerId),
			[peer()]
		);
	});

	test('an address where the grant is not proved goes after 30 days, but never the only one', async () => {
		let ahead = 0;
		const b = app(await start('patient'), { now: () => Date.now() + ahead });
		await b.consumer.start();
		const grant = await pair(s, b);
		const record = await b.store.grants.get(`sign-in-at|${grant.grantId}`);
		const goneNode = await start('long-gone');
		const gone = peer(goneNode);
		await goneNode.stop();
		record.addresses.unshift({ peerId: gone, addrs: [], provedAt: 1, failingSince: 0 });
		await b.store.grants.set(`sign-in-at|${grant.grantId}`, record);
		const known = async () =>
			/** @type {any} */ ((await b.consumer.grants())[0]).addresses.map(
				(/** @type {any} */ x) => x.peerId
			);
		assert.deepEqual(await b.consumer.call(gone, 'invoice', 'help'), { public: true });
		assert.ok((await known()).includes(gone));
		ahead = 31 * 24 * 3600 * 1000;
		await b.consumer.call(gone, 'invoice', 'help');
		assert.deepEqual(await known(), [peer()]);
		// Somebody has the old libp2p key. An app that still calls the old address reaches the
		// provider where it is, and the peer there gets nothing.
		const back = await start('back', { privateKey: keyOf(goneNode) });
		const theirs = serve(back, {
			signIn: false,
			commands: { help: { handler: () => ({ public: false }) } }
		});
		await theirs.provider.start();
		await b.consumer.addProvider(back.getMultiaddrs()[0].toString());
		assert.deepEqual(await b.consumer.call(gone, 'invoice', 'help'), { public: true });
		assert.deepEqual(theirs.ran, []);
		theirs.clock.ahead = ahead;
		await assert.rejects(pair(theirs, b), refusal('PAIRING_DISABLED'));
		// Now the only one fails, for long.
		await s.provider.revoke(grant.grantId);
		for (const later of [32, 70]) {
			ahead = later * 24 * 3600 * 1000;
			await consumerNode.hangUp(providerNode.peerId);
			await assert.rejects(b.consumer.call(peer(), 'invoice', 'status'));
		}
		assert.deepEqual(await known(), [peer()]);
		assert.equal(await b.consumer.removeGrantAddress(grant.grantId, peer()), false);
	});
});

describe('stores that devices share', () => {
	test('using a grant never writes it again, on either side, so it brings none back', async () => {
		/** @param {any} store @param {string[]} keys */
		const noting = (store, keys) => ({
			...store,
			set: async (/** @type {string} */ k, /** @type {any} */ v) => {
				keys.push(k);
				return store.set(k, v);
			}
		});
		/** @type {string[]} */ const provided = [];
		/** @type {string[]} */ const consumed = [];
		await s.provider.stop();
		s = serve(providerNode, {
			store: { grants: noting(memoryStore(), provided), invitations: memoryStore() }
		});
		await s.provider.start();
		const b = app(await start('device'), {
			store: { grants: noting(memoryStore(), consumed), statements: memoryStore() }
		});
		await b.consumer.start();
		const grant = await pair(s, b);
		await b.consumer.call(peer(), 'invoice', 'status');
		await b.consumer.call(peer(), 'invoice', 'status');
		assert.equal(provided.filter((k) => k === grant.grantId).length, 1);
		assert.equal(consumed.filter((k) => k === `sign-in|${grant.grantId}`).length, 1);
		const [listed] = await s.provider.grants();
		assert.ok(/** @type {number} */ (listed.lastSignInAt) > 0);
		assert.ok(listed.lastUsedAt >= /** @type {number} */ (listed.lastSignInAt));
		// Another device revoked it, and a use was noted after that.
		await s.store.grants.delete(grant.grantId);
		assert.deepEqual(await s.provider.grants(), []);
		await s.provider.stop();
		await s.provider.start();
		assert.deepEqual(
			await s.store.grants.values(),
			[],
			'what was noted of it goes at the next start'
		);
	});
});

describe('the end of a grant', () => {
	test('unpairing signs in first, and ends it on both sides', async () => {
		await pair(s, a);
		assert.equal(await a.consumer.unpair(peer(), 'invoice'), true);
		assert.deepEqual(await a.consumer.grants(), []);
		assert.deepEqual(await s.provider.grants(), []);
		assert.equal(s.provider.sessions().length, 0);
		await assert.rejects(a.consumer.call(peer(), 'invoice', 'status'), refusal('PAIRING_REQUIRED'));
	});

	test('unpairing a grant the provider does not prove any more keeps the record', async () => {
		const grant = await pair(s, a);
		await s.provider.revoke(grant.grantId);
		await assert.rejects(
			a.consumer.unpair(peer(), 'invoice'),
			refusal('SIGN_IN_FAILED', { proved: false })
		);
		assert.equal((await a.consumer.grants()).length, 1);
	});

	test('a grant that has expired is not ended at the provider, and the app drops it here', async () => {
		await s.provider.stop();
		s = serve(providerNode, { grantLifetimeMs: 60_000 });
		await s.provider.start();
		const grant = await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		s.clock.ahead = 61_000;
		// Once on the connection that was signed in to it, once on a new one.
		for (const next of [() => {}, () => consumerNode.hangUp(providerNode.peerId)]) {
			await next();
			await assert.rejects(a.consumer.unpair(peer(), 'invoice'), refusal('GRANT_EXPIRED'));
			assert.equal((await a.consumer.grants()).length, 1);
		}
		assert.equal(await a.consumer.forgetGrant(grant.grantId), true);
		assert.deepEqual(await a.consumer.grants(), []);
		assert.equal((await s.provider.grants()).length, 1, 'listed until it is removed there');
	});

	test('GRANT_EXPIRED counts when the own record says so too', async () => {
		await s.provider.stop();
		s = serve(providerNode, { grantLifetimeMs: 60_000 });
		await s.provider.start();
		await pair(s, a);
		await a.consumer.call(peer(), 'invoice', 'status');
		s.clock.ahead = 61_000;
		// This consumer's clock says that the grant still lasts.
		await assert.rejects(
			a.consumer.call(peer(), 'invoice', 'status'),
			refusal('GRANT_EXPIRED', { ownRecordExpired: false })
		);
		const later = app(await start('later'), {
			store: { grants: a.store.grants, statements: memoryStore() },
			now: () => Date.now() + 61_000
		});
		await later.consumer.start();
		await assert.rejects(
			later.consumer.call(peer(), 'invoice', 'status'),
			refusal('GRANT_EXPIRED', { ownRecordExpired: true })
		);
	});
});

describe('a provider that limits sign-ins', () => {
	/** The connection the next call uses, new and without a session. */
	async function connected() {
		await consumerNode.hangUp(providerNode.peerId);
		return consumerNode.dial(providerNode.getMultiaddrs()[0]);
	}
	const me = () => consumerNode.peerId.toString();
	/** Waits as long as a provider's limit lasts pass at once, on its clock too. @param {any} t */
	const waitsOut = (t) =>
		shortWaits(t, (ms) => {
			if (ms <= 50_000 || ms > 60_000) return false;
			s.clock.ahead = 61_000;
			return true;
		});

	test('its limit per connection: the call waits as long as it was told, and then runs', async (t) => {
		const grant = await pair(s, a);
		const connection = await connected();
		const wrong = { grantId: grant.grantId, secret: randomBytes(32) };
		for (let i = 0; i < 5; i++) {
			const { answer } = await askSignIn(connection, wrong, { consumerPeerId: me() });
			assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
		}
		const waits = waitsOut(t);
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(waits.length, 1);
	});

	/** Spend the 30 sign-ins of a minute. @param {string} grantId */
	async function spend(grantId) {
		const { secretHex } = await a.store.grants.get(`sign-in|${grantId}`);
		const held = { grantId, secret: fromHex(secretHex) };
		const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
		const statement = await statementOf(key, me());
		for (let i = 0; i < 30; i++) {
			const asked = await askSignIn(connection, held, { consumerPeerId: me() });
			const { answer } = await finishSignIn(connection, held, asked, statement);
			assert.equal(answer.status, 'GRANTED');
		}
	}

	test('its limit per grant: the same', async (t) => {
		const grant = await pair(s, a);
		await spend(grant.grantId);
		await connected();
		const waits = waitsOut(t);
		assert.deepEqual(await a.consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(waits.length, 1);
	});

	test('… and when that does not end, the app is told how long, after a few tries', async (t) => {
		const grant = await pair(s, a);
		await spend(grant.grantId);
		await connected();
		const waits = shortWaits(t, (ms) => ms > 50_000 && ms <= 60_000);
		await assert.rejects(a.consumer.call(peer(), 'invoice', 'status'), (e) => {
			const { retryAfterMs } = /** @type {any} */ (e).signIn;
			assert.ok(retryAfterMs > 50_000 && retryAfterMs <= 60_000);
			return refusal('RATE_LIMITED', { proved: true })(e);
		});
		assert.equal(waits.length, 2);
		assert.deepEqual(s.ran, []);
	});

	test('… and a call that may not take that long ends when its signal does', async () => {
		const grant = await pair(s, a);
		await spend(grant.grantId);
		await connected();
		const from = Date.now();
		await assert.rejects(
			a.consumer.call(peer(), 'invoice', 'status', {}, { signal: AbortSignal.timeout(500) }),
			(e) => /** @type {any} */ (e).name === 'TimeoutError'
		);
		assert.ok(Date.now() - from < 5_000);
		assert.deepEqual(s.ran, []);
	});
});
