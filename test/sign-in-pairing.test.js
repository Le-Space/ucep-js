// SPDX-License-Identifier: MIT
// Pairing with a provider that offers sign-in (ucep-auth.md §2.1, §5.3,
// §6.1), and who meets whom during the change-over: an older consumer (the
// published 0.2.0-draft.9), an older provider, and a provider that does not
// offer sign-in. All data made up.
import { afterEach, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { pbStream } from '@libp2p/utils';
import * as draft9 from 'ucep-draft9';

import { UcepError, createConsumer, createProvider, memoryStore, messages } from '../src/index.js';
import { randomBytes } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
	PROTOCOL,
	READ,
	UP,
	appKey,
	node,
	passkey,
	shortWaits,
	until
} from './helpers/sign-in.js';

/** @type {any} */ let providerNode;
/** @type {any} */ let consumerNode;
/** @type {Awaited<ReturnType<typeof passkey>>} */ let key;

beforeEach(async () => {
	providerNode = await node('provider');
	consumerNode = await node('consumer');
	key = await passkey();
});
afterEach(() => Promise.all([providerNode.stop(), consumerNode.stop()]));

const peer = () => providerNode.peerId.toString();

/** @param {any} [options] @param {typeof createProvider} [create] */
async function serve(options = {}, create = createProvider) {
	/** @type {any[]} */ const ran = [];
	let number = 0;
	const provider = create({
		libp2p: providerNode,
		manifest: MANIFEST,
		commands: {
			help: { handler: () => ({ public: true }) },
			status: {
				scope: READ,
				handler: (/** @type {any} */ ctx) => {
					ran.push(ctx);
					return { state: 'created' };
				}
			},
			'create-eigenbeleg': {
				scope: CREATE,
				idempotent: true,
				handler: () => ({ number: ++number })
			}
		},
		...options
	});
	await provider.start();
	return { provider, ran };
}

/** @param {any} [options] */
async function app(options = {}) {
	const store = { grants: memoryStore(), statements: memoryStore() };
	const consumer = createConsumer({
		libp2p: consumerNode,
		label: 'Belege (Test)',
		did: key.did,
		signDid: (hash) => key.assert(hash, UP),
		signStatement: (hash) => key.assert(hash),
		store,
		signInPauseMs: 10,
		...options
	});
	await consumer.start();
	return { consumer, store };
}

/** Approve what comes, with the code the consumer shows. @param {any} provider @param {any} [then] */
function human(provider, then = {}) {
	const shown = {
		code: '',
		codes: /** @type {string[]} */ ([]),
		pending: /** @type {any[]} */ ([])
	};
	provider.events.addEventListener('pairing:pending', async (/** @type {any} */ e) => {
		shown.pending.push(e.detail);
		await until(() => shown.code === e.detail.sas);
		await then.before?.(e.detail);
		await provider.approve(e.detail.id, { code: shown.code }).catch(then.failed ?? (() => {}));
	});
	return {
		shown,
		onCode: (/** @type {string} */ sas) => {
			shown.code = sas;
			shown.codes.push(sas);
		}
	};
}

/** @param {string} code @param {RegExp} [text] */
const refusal = (code, text) => (/** @type {any} */ e) => {
	assert.ok(e instanceof UcepError || e instanceof draft9.UcepError, String(e?.stack ?? e));
	assert.equal(e.code, code, e.stack);
	if (text) assert.match(e.message, text);
	return true;
};

describe('pairing with a provider that offers sign-in', () => {
	test('in-band, with a passkey; the grant is there when the human approves', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		provider.openPairingWindow();
		const { onCode, shown } = human(provider);
		const grant = await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode });
		assert.equal(grant.signIn, true);
		assert.equal(shown.codes.length, 1);
		assert.equal(shown.pending[0].replaces, '');
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		// the window closed after the first grant
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode, replace: false }),
			refusal('PAIRING_DISABLED')
		);
	});

	test('an answer that was lost is asked for again: one grant, with its secret', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		// The provider grants, and the stream of that answer is lost.
		provider.events.addEventListener(
			'pairing:granted',
			() => {
				for (const c of consumerNode.getConnections()) c.abort(new Error('lost'));
			},
			{ once: true }
		);
		const grant = await consumer.pairWithInvitation(uri);
		assert.equal((await provider.grants()).length, 1);
		assert.equal((await provider.grants())[0].grantId, grant.grantId);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
	});

	test('a consumer that cannot sign in is told so, before anything is asked', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app({ signStatement: undefined });
		assert.equal(consumer.canSignIn, false);
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		await assert.rejects(consumer.pairWithInvitation(uri), refusal('PAIRING_DISABLED'));
		provider.openPairingWindow();
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode: () => {} }),
			refusal('PAIRING_DISABLED', /needs an update/)
		);
		assert.equal(key.prompts, 0);
	});

	test('a key that lies in the app: refused, unless the extension allows RAW statements', async () => {
		const raw = await appKey();
		const options = { did: raw.did, signDid: raw.sign, signStatement: raw.sign };
		const strict = await serve({ signIn: true });
		const { consumer } = await app(options);
		const first = await strict.provider.createInvitation({ scopes: [READ] });
		await assert.rejects(consumer.pairWithInvitation(first.uri), refusal('DID_REQUIRED'));
		await strict.provider.stop();
		const { provider } = await serve({ signIn: true, allowRawStatement: true });
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		await consumer.pairWithInvitation(uri);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
	});
});

describe('pairing again', () => {
	test('the grant that is named and proved goes, with its sessions; its request ids stay', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer, store } = await app();
		const first = await provider.createInvitation({ scopes: [CREATE] });
		const old = await consumer.pairWithInvitation(first.uri);
		const made = await consumer.call(
			peer(),
			'invoice',
			'create-eigenbeleg',
			{},
			{ requestId: 'x' }
		);
		assert.equal(made.number, 1);
		const { onCode, shown } = human(provider);
		const { uri } = await provider.createInvitation({ scopes: [READ, CREATE] });
		/** @type {any[]} */ const closed = [];
		provider.events.addEventListener('session:closed', (/** @type {any} */ e) =>
			closed.push(e.detail.reason)
		);
		const grant = await consumer.pairWithInvitation(uri, { onCode });
		assert.equal(shown.pending[0].replaces, old.grantId, 'the human is told which grant');
		assert.equal(grant.replaced, old.grantId);
		assert.equal(grant.keptBeside, undefined);
		assert.deepEqual(closed, ['replaced']);
		assert.deepEqual(
			(await provider.grants()).map((g) => g.grantId),
			[grant.grantId]
		);
		assert.deepEqual(
			(await store.grants.values()).map((/** @type {any} */ g) => g.grantId ?? g.addressesOf),
			[grant.grantId, grant.grantId],
			'nothing of the old one is left'
		);
		const again = await consumer.call(
			peer(),
			'invoice',
			'create-eigenbeleg',
			{},
			{ requestId: 'x' }
		);
		assert.equal(again.number, 1);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
	});

	test('one that names none stands beside the others, also for the same DID', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const first = await provider.createInvitation({ scopes: [CREATE] });
		const old = await consumer.pairWithInvitation(first.uri);
		const second = await provider.createInvitation({ scopes: [READ] });
		const grant = await consumer.pairWithInvitation(second.uri, { replace: false });
		assert.equal(grant.replaced, undefined);
		assert.equal((await provider.grants()).length, 2);
		assert.equal((await consumer.grants()).length, 2);
		// The newest is used, unless the app names one.
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		await assert.rejects(
			consumer.call(peer(), 'invoice', 'create-eigenbeleg'),
			refusal('SCOPE_MISSING')
		);
		const { number } = await consumer.call(
			peer(),
			'invoice',
			'create-eigenbeleg',
			{},
			{ grantId: old.grantId }
		);
		assert.equal(number, 1);
	});

	test('a grant the provider does not hold any more: the pairing goes on beside it, and says so', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		await provider.revoke(old.grantId);
		const second = await provider.createInvitation({ scopes: [READ] });
		// Named by the app itself: it hears of the refusal.
		await assert.rejects(
			consumer.pairWithInvitation(second.uri, { replace: old.grantId }),
			refusal('REPLACE_REFUSED')
		);
		const grant = await consumer.pairWithInvitation(second.uri);
		assert.equal(grant.replaced, undefined);
		assert.equal(grant.keptBeside, old.grantId);
		assert.equal((await consumer.grants()).length, 2);
		// The newest answers, and the dead one is not in its way.
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		// The same in-band.
		await provider.revoke(grant.grantId);
		await consumer.forgetGrant(old.grantId);
		provider.openPairingWindow();
		const { onCode, shown } = human(provider);
		const third = await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode });
		assert.equal(third.keptBeside, grant.grantId);
		assert.equal(shown.codes.length, 2, 'the pairing started anew, with a new code');
		assert.equal(shown.pending.length, 1, 'the human was asked once');
	});

	test('revoked between the first check and the approval: refused on both sides', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		/** @type {any[]} */ const errors = [];
		const { onCode } = human(provider, {
			before: () => provider.revoke(old.grantId),
			failed: (/** @type {any} */ e) => errors.push(e.code)
		});
		const second = await provider.createInvitation({ scopes: [READ] });
		await assert.rejects(
			consumer.pairWithInvitation(second.uri, { onCode }),
			refusal('REPLACE_REFUSED')
		);
		assert.deepEqual(errors, ['REPLACE_REFUSED']);
		assert.deepEqual(await provider.grants(), []);
		assert.equal((await consumer.grants()).length, 1);
	});

	test('in-band a grant is named only at the PeerId where it was paired', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer, store } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		const record = await store.grants.get(`sign-in|${old.grantId}`);
		await store.grants.set(`sign-in|${old.grantId}`, {
			...record,
			pairedPeerId: consumerNode.peerId.toString()
		});
		provider.openPairingWindow();
		const { onCode, shown } = human(provider);
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode, replace: old.grantId }),
			refusal('REPLACE_REFUSED')
		);
		assert.equal(shown.codes.length, 0, 'said before anything is sent');
		await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode });
		assert.equal(shown.pending[0].replaces, '');
		assert.equal((await provider.grants()).length, 2);
	});

	/**
	 * A peer that grants whatever it is asked, and answers the first request of a sign-in as told.
	 *
	 * @param {any} manifest @param {any} granted
	 * @param {any} [first] a SignInResponse, or null to reset the stream
	 * @returns {Promise<any[]>} what it was sent, manifest requests left out
	 */
	async function grantsAll(
		manifest,
		granted,
		first = { status: 'DENIED', errorCode: 'GRANT_EXPIRED' }
	) {
		/** @type {any[]} */ const got = [];
		await providerNode.handle(PROTOCOL, async (/** @type {any} */ stream) => {
			const pb = pbStream(stream);
			const req = /** @type {any} */ (await pb.read(messages.Request));
			if (!req.manifest) got.push(req);
			if (req.signIn && !first) return stream.abort(new Error('reset'));
			const res = req.manifest
				? {
						manifest: {
							manifest: { ...MANIFEST, ucepVersion: 3, pairingModes: ['INVITATION'], ...manifest }
						}
					}
				: req.pair
					? { pair: { status: 'GRANTED', scopes: [READ], ...granted } }
					: { signIn: first };
			await pb.write(/** @type {any} */ (res), messages.Response);
			await stream.close();
		});
		return got;
	}

	test('a first answer that proves nothing gets nothing more: no DID, no statement, no command', async (t) => {
		const waits = shortWaits(t, (ms) => ms === 60_000);
		const real = await serve({ signIn: true });
		const { consumer } = await app();
		const { uri } = await real.provider.createInvitation({ scopes: [READ] });
		await consumer.pairWithInvitation(uri);
		await real.provider.stop();
		const pending = { status: 'PENDING', signInId: 'made-up', nonce: randomBytes(32) };
		/** @type {[string, any, number][]} the answer, and how often it is worth asking */
		const answers = [
			['a proof that does not verify', { ...pending, proof: randomBytes(32) }, 1],
			['a proof that is not one', { ...pending, proof: randomBytes(31) }, 1],
			['an id outside its alphabet', { ...pending, signInId: 'a\nb', proof: randomBytes(32) }, 1],
			['its one failure answer', { status: 'DENIED', errorCode: 'SIGN_IN_FAILED' }, 1],
			['GRANTED', { status: 'GRANTED', scopes: [READ] }, 3],
			['an expiry', { status: 'DENIED', errorCode: 'GRANT_EXPIRED' }, 3],
			['a limit', { status: 'DENIED', errorCode: 'RATE_LIMITED', retryAfterMs: 9_000_000n }, 3],
			['a reset', null, 3]
		];
		const before = key.prompts;
		for (const [name, first, times] of answers) {
			const got = await grantsAll({ signIn: true }, {}, first);
			for (const command of ['status', 'help']) {
				await assert.rejects(consumer.call(peer(), 'invoice', command), (e) => {
					assert.equal(/** @type {any} */ (e).signIn?.proved, false, name);
					return refusal('SIGN_IN_FAILED')(e);
				});
			}
			assert.equal(got.length, 2 * times, name);
			for (const { command, signIn } of got) {
				assert.equal(command, undefined, name);
				assert.equal(signIn.signInId, '', name);
				assert.equal(signIn.did, '', name);
				assert.equal(signIn.statement.length, 0, name);
			}
			await providerNode.unhandle(PROTOCOL);
		}
		// Two commands, asked three times each: a peer that proved nothing is waited for a minute.
		assert.equal(waits.length, 4);
		assert.equal(key.prompts, before);
		assert.equal((await consumer.grants()).length, 1);
	});

	test('a peer that grants without proving the old secret back does not end the old record', async () => {
		const real = await serve({ signIn: true });
		const { consumer } = await app();
		const first = await real.provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		const { uri } = await real.provider.createInvitation({ scopes: [READ] });
		await real.provider.stop();
		await grantsAll(
			{ signIn: true },
			{ grantId: 'made-up', grantSecret: randomBytes(32), replacedProof: randomBytes(32) }
		);
		const grant = await consumer.pairWithInvitation(uri);
		assert.equal(grant.replaced, undefined);
		assert.equal(grant.keptBeside, old.grantId);
		assert.deepEqual(
			new Set((await consumer.grants()).map((g) => g.grantId)),
			new Set([old.grantId, 'made-up'])
		);
		// Nor does what it says about a sign-in count: it proved nothing.
		await assert.rejects(
			consumer.call(peer(), 'invoice', 'status', {}, { grantId: old.grantId }),
			refusal('SIGN_IN_FAILED')
		);
	});

	test('GRANTED without a secret of 32 bytes, from a provider that offers sign-in, is no grant', async () => {
		const real = await serve({ signIn: true });
		const { consumer } = await app();
		const { uri } = await real.provider.createInvitation({ scopes: [READ] });
		await real.provider.stop();
		for (const grantSecret of [undefined, randomBytes(31)]) {
			await grantsAll({ signIn: true }, { grantId: 'made-up', grantSecret });
			await assert.rejects(consumer.pairWithInvitation(uri), refusal('INTERNAL', /secret/));
			await providerNode.unhandle(PROTOCOL);
		}
		assert.deepEqual(await consumer.grants(), []);
	});
});

describe('two grants at one address', () => {
	test('each call runs under the grant it asked for, also at the same time on one connection', async () => {
		/** A store that takes its time. */
		const slow = () => {
			const store = memoryStore();
			const later = () => new Promise((r) => setTimeout(r, 3));
			return {
				...store,
				set: async (/** @type {string} */ k, /** @type {any} */ v) => (
					await later(),
					store.set(k, v)
				)
			};
		};
		const { provider } = await serve({
			signIn: true,
			store: { grants: slow(), invitations: memoryStore() },
			commands: {
				who: { scope: READ, handler: (/** @type {any} */ { grant }) => grant.grantId },
				anyone: { handler: () => 'public' }
			}
		});
		const { consumer } = await app();
		const ids = [];
		for (let i = 0; i < 2; i++) {
			const { uri } = await provider.createInvitation({ scopes: [READ] });
			ids.push((await consumer.pairWithInvitation(uri, { replace: false })).grantId);
		}
		let answered = 0;
		// Four at a time: a provider takes eight streams on a connection, sign-ins included.
		for (let round = 0; round < 6; round++) {
			await Promise.all(
				[ids[0], ids[1], ids[0], ids[1]].map(async (grantId, i) => {
					await new Promise((r) => setTimeout(r, i * 2));
					assert.equal(await consumer.call(peer(), 'invoice', 'who', {}, { grantId }), grantId);
					answered++;
				})
			);
		}
		assert.equal(answered, 24);

		// A command that is long on its way: the sign-in to the other grant waits for its answer.
		const under = (/** @type {string} */ grantId) =>
			consumer.call(peer(), 'invoice', 'who', {}, { grantId });
		assert.equal(await under(ids[0]), ids[0]);
		const connections = consumerNode
			.getConnections()
			.filter((/** @type {any} */ c) => c.status === 'open');
		assert.equal(connections.length, 1);
		const [connection] = connections;
		const open = connection.newStream;
		let opened = 0;
		connection.newStream = async (/** @type {any[]} */ ...args) => {
			if (++opened === 1) await new Promise((r) => setTimeout(r, 150));
			return open.apply(connection, args);
		};
		const slowly = under(ids[0]);
		while (!opened) await new Promise((r) => setTimeout(r, 1));
		assert.deepEqual(await Promise.all([slowly, under(ids[1])]), ids);
		assert.equal(await consumer.call(peer(), 'invoice', 'anyone'), 'public');
	});
});

describe('the change-over', () => {
	/** The published 0.2.0-draft.9 as a consumer. */
	async function olderApp() {
		const consumer = draft9.createConsumer({
			libp2p: consumerNode,
			label: 'An older app',
			did: key.did,
			signDid: (hash) => key.assert(hash, UP)
		});
		await consumer.start();
		return consumer;
	}

	test('an older consumer reads the manifest, uses public commands, and is told to update', async () => {
		assert.equal(draft9.UCEP_VERSION, 2);
		const { provider, ran } = await serve({ signIn: true });
		const consumer = await olderApp();
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		const manifest = await consumer.fetchManifest(peer(), PROTOCOL);
		assert.equal(manifest.ucepVersion, 3);
		assert.deepEqual(manifest.pairingModes, ['INVITATION', 'IN_BAND']);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'help'), { public: true });
		await assert.rejects(consumer.call(peer(), 'invoice', 'status'), refusal('PAIRING_REQUIRED'));
		const { uri, invitationId } = await provider.createInvitation({ scopes: [READ] });
		await assert.rejects(
			consumer.pairWithInvitation(uri),
			refusal('PAIRING_DISABLED', /needs an update/)
		);
		provider.openPairingWindow();
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode: () => {} }),
			refusal('PAIRING_DISABLED', /needs an update/)
		);
		assert.equal(ran.length, 0);
		assert.deepEqual(await provider.grants(), []);
		// The invitation still serves an app that can sign in.
		assert.ok(invitationId);
		const { consumer: newer } = await app();
		await newer.pairWithInvitation(uri);
	});

	test('its grant ends when the provider begins to offer sign-in; the updated app pairs once more', async () => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const before = await serve({ store });
		const older = await olderApp();
		const first = await before.provider.createInvitation({ scopes: [READ] });
		await older.pairWithInvitation(first.uri);
		assert.deepEqual(await older.call(peer(), 'invoice', 'status'), { state: 'created' });
		// The app updates first and keeps its record: it works as before.
		const { consumer, store: own } = await app();
		for (const g of await older.grants()) {
			await own.grants.set(`${g.providerPeerId}|${g.extensionId}`, g);
		}
		await older.stop();
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(key.prompts, 1, 'the binding of the first pairing, and nothing since');
		await before.provider.stop();
		// Then the provider changes.
		const after = await serve({ store, signIn: true });
		await assert.rejects(consumer.call(peer(), 'invoice', 'status'), refusal('PAIRING_REQUIRED'));
		const { uri } = await after.provider.createInvitation({ scopes: [READ] });
		const grant = await consumer.pairWithInvitation(uri);
		assert.equal(grant.signIn, true);
		assert.equal((await consumer.grants()).length, 1, 'the record of the old kind is gone');
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
	});

	for (const [name, create] of /** @type {[string, any][]} */ ([
		['that does not offer sign-in', createProvider],
		['of revision 2 (0.2.0-draft.9)', draft9.createProvider]
	])) {
		test(`a consumer that can sign in, at a provider ${name}: as before, with no statement`, async () => {
			const { provider } = await serve({}, create);
			const { consumer } = await app();
			const { uri } = await provider.createInvitation({ scopes: [READ] });
			const grant = await consumer.pairWithInvitation(uri);
			assert.equal('signIn' in grant, false);
			assert.deepEqual(Object.keys(grant).sort(), [
				'expiresAt',
				'extensionId',
				'grantId',
				'providerPeerId',
				'scopes'
			]);
			assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
			assert.equal(key.prompts, 1, 'the binding of the pairing only');
			provider.openPairingWindow();
			const { onCode } = human(provider);
			await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode });
			assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
			assert.equal((await provider.grants()).length, 1);
			// It knows no grant to replace, so a pairing that has to replace one does not begin.
			const { uri: next } = await provider.createInvitation({ scopes: [READ] });
			await assert.rejects(
				consumer.pairWithInvitation(next, { replace: 'made-up' }),
				refusal('REPLACE_REFUSED')
			);
			assert.equal(await consumer.unpair(peer(), 'invoice'), true);
			assert.deepEqual(await consumer.grants(), []);
			assert.equal(await consumer.signInReady(), null);
		});
	}
});
