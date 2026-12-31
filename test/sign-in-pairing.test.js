// SPDX-License-Identifier: MIT
// Pairing with a provider that offers sign-in (ucep-auth.md §2.1, §5.3,
// §6.1), and who meets whom during the change-over: an older consumer (the
// published 0.2.0-draft.9), an older provider, and a provider that does not
// offer sign-in. All data made up.
import { afterEach, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { pbStream } from '@libp2p/utils';
import * as draft9 from 'ucep-draft9';

import {
	UcepError,
	createConsumer,
	createProvider,
	inBandCommitment,
	memoryStore,
	messages,
	signInProofP,
	signInTranscript
} from '../src/index.js';
import { fromHex, randomBytes } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
	PROTOCOL,
	READ,
	UP,
	appKey,
	node,
	passkey,
	shortLimits,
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
		signDid: (hash) => key.assert(hash),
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

/**
 * A peer whose answers a test writes itself.
 *
 * @param {any} libp2p @param {(req: any) => any} answer
 * @returns {Promise<{ kind: string, on: string, req: any }[]>} what it was sent, and on which connection
 */
async function scripted(libp2p, answer) {
	/** @type {{ kind: string, on: string, req: any }[]} */ const got = [];
	await libp2p.handle(
		PROTOCOL,
		async (/** @type {any} */ stream, /** @type {any} */ connection) => {
			const pb = pbStream(stream);
			const req = /** @type {any} */ (await pb.read(messages.Request));
			const kind = ['manifest', 'pair', 'signIn', 'command'].find((k) => req[k]) ?? '';
			got.push({ kind, on: connection.id, req });
			await pb.write(await answer(req), messages.Response);
			await stream.close();
		}
	);
	return got;
}
/** @param {any} [more] */
const manifestAnswer = (more = {}) => ({
	manifest: {
		manifest: { ...MANIFEST, ucepVersion: 3, pairingModes: ['INVITATION', 'IN_BAND'], ...more }
	}
});

/** How many pairings a provider has shown so far. @type {WeakMap<any, number>} */
const shownBy = new WeakMap();
const pendingAt = async (/** @type {any} */ provider) => {
	if (!shownBy.has(provider)) {
		shownBy.set(provider, 0);
		provider.events.addEventListener('pairing:pending', () =>
			shownBy.set(provider, (shownBy.get(provider) ?? 0) + 1)
		);
	}
	return shownBy.get(provider) ?? 0;
};

describe('pairing with a provider that offers sign-in', () => {
	test('in-band, with a passkey', async () => {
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
		// the window closed after the first approval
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

	test('it is asked for until somebody answers: the provider was away when its human approved', async () => {
		for (const inBand of [false, true]) {
			const { provider } = await serve({ signIn: true, confirmInvitations: true });
			const { consumer } = await app();
			await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
			/** @type {string} */ let code = '';
			const onCode = (/** @type {string} */ sas) => (code = sas);
			let away = false;
			let lost = 0;
			// Its streams break from the approval on, and nine more requests are lost.
			provider.events.addEventListener('pairing:pending', async (/** @type {any} */ e) => {
				await until(() => code === e.detail.sas);
				away = true;
				await provider.approve(e.detail.id, { code });
			});
			const patched = new Set();
			const breaks = () => {
				for (const c of consumerNode.getConnections()) {
					if (patched.has(c)) continue;
					patched.add(c);
					const newStream = c.newStream.bind(c);
					c.newStream = async (/** @type {any[]} */ ...args) => {
						if (away && ++lost <= 9) {
							c.abort(new Error('suspended'));
							throw new Error('suspended');
						}
						return newStream(...args);
					};
				}
			};
			breaks();
			consumerNode.addEventListener('connection:open', breaks);
			const grant = inBand
				? (provider.openPairingWindow(),
					await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode }))
				: await consumer.pairWithInvitation(
						(await provider.createInvitation({ scopes: [READ] })).uri,
						{ onCode }
					);
			consumerNode.removeEventListener('connection:open', breaks);
			assert.ok(lost > 9, String(lost));
			assert.deepEqual(
				(await provider.grants()).map((g) => g.grantId),
				[grant.grantId]
			);
			await consumer.stop();
			await provider.stop();
		}
	});

	test('… and given up when nobody answers for long, or when its user ends it', async () => {
		for (const [name, inBand, minutes] of /** @type {[string, boolean, number][]} */ ([
			['in-band: six minutes after the start', true, 6],
			['with an invitation: four minutes after its end', false, 14]
		])) {
			const clock = { ahead: 0 };
			const { provider } = await serve({ signIn: true, confirmInvitations: true });
			const { consumer } = await app({ now: () => Date.now() + clock.ahead });
			await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
			const pair = async (/** @type {any} */ options) => {
				if (inBand) {
					provider.openPairingWindow();
					return consumer.pairInBand(peer(), 'invoice', { scopes: [READ], ...options });
				}
				const { uri } = await provider.createInvitation({ scopes: [READ] });
				return consumer.pairWithInvitation(uri, options);
			};
			await pendingAt(provider);
			/** @type {any} */ let over;
			const asking = pair({ onCode: () => {} }).catch((e) => (over = e));
			await until(async () => (await pendingAt(provider)) > 0);
			await provider.stop();
			clock.ahead = minutes * 60_000 - 5_000;
			await new Promise((r) => setTimeout(r, 1500));
			assert.equal(over, undefined, name);
			clock.ahead = minutes * 60_000 + 1_000;
			await asking;
			assert.ok(over instanceof Error, name);

			clock.ahead = 0;
			// The provider's node tells the consumer a second or more later that it went, and that it is
			// back. Only then is it one that serves the extension again.
			const seen = (/** @type {string} */ status) =>
				until(async () => (await consumer.catalogue()).every((e) => e.status === status), 15_000);
			await seen('withdrawn');
			await provider.start();
			await seen('online');
			const user = new AbortController();
			/** @type {any} */ let shown;
			provider.events.addEventListener('pairing:pending', (/** @type {any} */ e) => {
				shown = e.detail;
			});
			const ended = pair({ onCode: () => {}, signal: user.signal });
			await until(() => shown);
			user.abort(new Error('ended by its user'));
			await assert.rejects(ended, /ended by its user/, name);
			// What the human approves now is not fetched, and nothing was granted.
			await provider.approve(shown.id, { code: shown.sas });
			await new Promise((r) => setTimeout(r, 1200));
			assert.deepEqual(await provider.grants(), [], name);
			await consumer.stop();
			await provider.stop();
		}
	});

	test('its user ends it while the grant is on its way: that is kept, and nothing is lost', async () => {
		for (const inBand of [false, true]) {
			const { provider } = await serve({ signIn: true, confirmInvitations: true });
			const { consumer, store } = await app();
			await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
			const user = new AbortController();
			const { onCode } = human(provider);
			/** @param {any} [options] */
			const pair = async (options) => {
				if (!inBand) {
					const { uri } = await provider.createInvitation({ scopes: [READ] });
					return consumer.pairWithInvitation(uri, { onCode, ...options });
				}
				provider.openPairingWindow();
				return consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode, ...options });
			};
			const old = await pair();
			provider.events.addEventListener('pairing:granted', () => user.abort(new Error('ended')));
			const grant = await pair({ signal: user.signal });
			assert.ok(user.signal.aborted);
			assert.notEqual(grant.grantId, old.grantId);
			const held = (await provider.grants()).map((g) => g.grantId);
			assert.deepEqual(held, [grant.grantId]);
			const here = (await store.grants.values()).map((/** @type {any} */ g) => g.grantId);
			assert.deepEqual(here.filter(Boolean), [grant.grantId]);
			await consumer.stop();
			await provider.stop();
		}
	});

	test('… and at once elsewhere: no signature is asked for, and no answer waited for', async () => {
		/** @type {any} */ let hangs;
		const invitations = memoryStore();
		const get = invitations.get.bind(invitations);
		invitations.get = async (/** @type {string} */ id) => {
			if (hangs) await new Promise((r) => (hangs = r));
			return get(id);
		};
		const { provider } = await serve({
			signIn: true,
			confirmInvitations: true,
			store: { grants: memoryStore(), invitations }
		});
		let signed = 0;
		const signDid = (/** @type {any} */ hash) => {
			signed++;
			return key.assert(hash);
		};
		const { consumer } = await app({ signDid });
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		const early = new AbortController();
		const first = consumer.pairWithInvitation(uri, { signal: early.signal });
		early.abort(new Error('ended early'));
		await assert.rejects(first, /ended early/);
		assert.equal(signed, 0);
		// Ended before it began, and nobody is there: the dial that fails later troubles nobody.
		await consumerNode.hangUp(providerNode.peerId);
		await provider.stop();
		await providerNode.stop();
		await assert.rejects(consumer.pairWithInvitation(uri, { signal: early.signal }), /ended early/);
		await new Promise((r) => setTimeout(r, 200));
		await providerNode.start();
		await provider.start();

		hangs = true;
		const late = new AbortController();
		const second = consumer.pairWithInvitation(uri, { signal: late.signal });
		await until(() => typeof hangs === 'function');
		const at = Date.now();
		late.abort(new Error('ended late'));
		await assert.rejects(second, /ended late/);
		assert.ok(Date.now() - at < 6_000, 'a moment, not a minute');
		hangs();
		await consumer.stop();
		await provider.stop();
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

describe('a passkey that does not verify its user', () => {
	test('learns at the pairing that it cannot sign in, in both modes', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app({ signDid: (/** @type {any} */ h) => key.assert(h, UP) });
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		await assert.rejects(
			consumer.pairWithInvitation(uri),
			refusal('DID_REQUIRED', /verifies its user/)
		);
		provider.openPairingWindow();
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode: () => {} }),
			refusal('DID_REQUIRED', /verifies its user/)
		);
		assert.deepEqual(await provider.grants(), []);
	});
});

describe('which commitment the consumer makes in-band', () => {
	const inBand = (/** @type {any} */ consumer) =>
		consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode: () => {} });

	test('it goes by a manifest fetched right before, on the connection of the pairing', async () => {
		const { consumer } = await app();
		let offers = false;
		const got = await scripted(providerNode, (req) =>
			req.manifest
				? manifestAnswer(offers ? { signIn: true } : {})
				: { pair: { status: 'DENIED', errorCode: 'RATE_LIMITED' } }
		);
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		await until(async () => (await consumer.catalogue()).some((e) => e.manifest));
		// It began to offer sign-in since it was met.
		offers = true;
		// A second connection beside the first.
		await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
		await assert.rejects(inBand(consumer), refusal('RATE_LIMITED'));
		const [before, step1] = got.slice(-2);
		assert.deepEqual([before.kind, step1.kind], ['manifest', 'pair']);
		assert.equal(before.on, step1.on);
		assert.equal(step1.req.pair.commitment.length, 32);
		assert.equal(step1.req.pair.did, '', 'the DID itself comes in step 2');
	});

	test('it covers the DID there, and only nonceC at a provider that does not offer sign-in', async () => {
		for (const signIn of [true, false]) {
			const { consumer } = await app();
			const nonceP = randomBytes(32);
			const got = await scripted(providerNode, (req) => {
				if (req.manifest) return manifestAnswer({ signIn });
				return req.pair.pairingId
					? { pair: { status: 'DENIED', errorCode: 'PAIRING_DENIED' } }
					: { pair: { status: 'PENDING', pairingId: 'made-up', nonce: nonceP } };
			});
			await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
			await assert.rejects(inBand(consumer), refusal('PAIRING_DENIED'));
			const [step1, step2] = got.filter((x) => x.kind === 'pair').map((x) => x.req.pair);
			assert.equal(step1.signIn, true, 'what a consumer that can sign in always says');
			const { nonce, did } = step2;
			assert.equal(did, key.did);
			assert.deepEqual(
				step1.commitment,
				await inBandCommitment({ nonceC: nonce, did, signIn }),
				`signIn: ${signIn}`
			);
			assert.equal(got.filter((x) => x.kind === 'pair').length, 2, 'no other pairing started');
			await providerNode.unhandle(PROTOCOL);
			await consumer.stop();
		}
	});

	test('a provider that changes while the user signs the statement: nothing is sent', async () => {
		let offers = true;
		const got = await scripted(providerNode, () => manifestAnswer({ signIn: offers }));
		const { consumer } = await app({
			signStatement: (/** @type {any} */ hash) => {
				offers = false;
				return key.assert(hash);
			}
		});
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		await assert.rejects(inBand(consumer), refusal('PAIRING_DISABLED', /pair again/));
		assert.ok(got.every((x) => x.kind === 'manifest'));
	});

	test('a provider that began to offer sign-in since it was met: the pairing goes through', async () => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const before = await serve({ store });
		const { consumer } = await app();
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		await until(async () => (await consumer.catalogue()).some((e) => e.manifest));
		await before.provider.stop();
		const { provider } = await serve({ store, signIn: true });
		provider.openPairingWindow();
		const { onCode } = human(provider);
		const grant = await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode });
		assert.equal(grant.signIn, true);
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

	test('a grant the provider does not hold any more: the app is told, and pairs without it when its user says so', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		await provider.revoke(old.grantId);
		const second = await provider.createInvitation({ scopes: [READ] });
		// Named by the app, or by the library as the one there is: nothing goes on by itself.
		for (const replace of [old.grantId, undefined]) {
			await assert.rejects(
				consumer.pairWithInvitation(second.uri, { replace }),
				refusal('REPLACE_REFUSED')
			);
		}
		assert.deepEqual(await provider.grants(), []);
		// The refusal at the first check left the invitation as it was.
		const grant = await consumer.pairWithInvitation(second.uri, { replace: false });
		assert.equal(grant.replaced, undefined);
		assert.equal((await consumer.grants()).length, 2);
		// The newest answers, and the dead one is not in its way.
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		// The same in-band.
		await provider.revoke(grant.grantId);
		await consumer.forgetGrant(old.grantId);
		provider.openPairingWindow();
		const { onCode, shown } = human(provider);
		await assert.rejects(
			consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode }),
			refusal('REPLACE_REFUSED')
		);
		assert.equal(shown.codes.length, 1, 'no other pairing started');
		assert.equal(shown.pending.length, 0, 'the human was not asked');
		await consumer.pairInBand(peer(), 'invoice', { scopes: [READ], onCode, replace: false });
		assert.equal(shown.pending.length, 1);
		assert.equal((await provider.grants()).length, 1);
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

	test('what a connection proved under the old secret does not count for the new grant', async () => {
		const { provider } = await serve({ signIn: true });
		const { consumer, store } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		await consumer.call(peer(), 'invoice', 'status');
		const proved = async () => (await consumer.catalogue()).map((e) => e.manifestProved);
		assert.deepEqual(await proved(), [true]);
		const record = await store.grants.get(`sign-in|${old.grantId}`);
		const { onCode } = human(provider);
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		const grant = await consumer.pairWithInvitation(uri, { onCode });
		assert.equal(grant.replaced, old.grantId);
		assert.deepEqual(await proved(), [false], 'nor does the manifest fetched under it');
		assert.deepEqual(consumer.sessions(), []);
		const open = () => consumerNode.getConnections().map((/** @type {any} */ c) => c.id);
		const before = open();
		await provider.stop();
		// Whoever holds the old secret answers now, on the connection that is still open.
		const secret = fromHex(record.secretHex);
		const got = await scripted(providerNode, async (req) => {
			if (req.manifest) return manifestAnswer({ signIn: true });
			if (req.command) return { command: { requestId: req.command.requestId, success: true } };
			const { extensionId, grantId, nonce } = req.signIn;
			const lines = { signInId: 'made-up', nonceC: nonce, nonceP: randomBytes(32) };
			const transcript = signInTranscript({
				...lines,
				extensionId,
				grantId,
				providerPeerId: peer(),
				consumerPeerId: consumerNode.peerId.toString()
			});
			const proof = await signInProofP(secret, transcript);
			return {
				signIn: { status: 'PENDING', signInId: 'made-up', nonce: lines.nonceP, proof }
			};
		});
		for (const command of ['help', 'status']) {
			await assert.rejects(consumer.call(peer(), 'invoice', command), refusal('SIGN_IN_FAILED'));
		}
		assert.deepEqual(open(), before);
		assert.deepEqual(new Set(got.map((x) => x.kind)), new Set(['signIn']));
		assert.ok(got.every((x) => x.req.signIn.grantId === grant.grantId));
	});

	test('a secret that may have been copied: the old addresses are dropped, all but this one', async (t) => {
		const { provider } = await serve({ signIn: true });
		const { consumer, store } = await app();
		const first = await provider.createInvitation({ scopes: [READ] });
		const old = await consumer.pairWithInvitation(first.uri);
		// Another address of the grant: the provider's other device, or the copier's.
		const elsewhere = await node('elsewhere');
		t.after(() => elsewhere.stop());
		const other = elsewhere.peerId.toString();
		const got = await scripted(elsewhere, () => manifestAnswer({ signIn: true }));
		const at = await store.grants.get(`sign-in-at|${old.grantId}`);
		await store.grants.set(`sign-in-at|${old.grantId}`, {
			...at,
			addresses: [
				...at.addresses,
				{
					peerId: other,
					addrs: [elsewhere.getMultiaddrs()[0].toString()],
					provedAt: Date.now(),
					failingSince: 0
				}
			],
			formerPeerIds: ['an-earlier-one']
		});
		const { onCode } = human(provider);
		const again = async (/** @type {any} */ options) => {
			const { uri } = await provider.createInvitation({ scopes: [READ] });
			return /** @type {any} */ (await consumer.pairWithInvitation(uri, { onCode, ...options }));
		};
		const ids = (/** @type {any} */ g) => g.addresses.map((/** @type {any} */ a) => a.peerId);

		// Without the word they stay with the new grant.
		const kept = await again({});
		assert.deepEqual(ids(kept), [peer(), other]);
		assert.deepEqual(kept.formerPeerIds, ['an-earlier-one']);
		const grant = await again({ copied: true });
		assert.equal(grant.replaced, kept.grantId);
		assert.deepEqual(ids(grant), [peer()]);
		assert.deepEqual(new Set(grant.formerPeerIds), new Set(['an-earlier-one', other]));
		// What an app still sends there goes to the address that is left.
		assert.deepEqual(await consumer.call(other, 'invoice', 'status'), { state: 'created' });
		assert.deepEqual(got, []);

		// It needs a grant that is named, and an invitation is not spent without one.
		await consumer.forgetGrant(grant.grantId);
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		for (const replace of [undefined, false]) {
			await assert.rejects(
				consumer.pairWithInvitation(uri, { copied: true, replace }),
				refusal('REPLACE_REFUSED', /which grant/)
			);
		}
		await consumer.pairWithInvitation(uri);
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
		const waits = shortWaits(t, (ms) => ms === 60_000 || ms === 25_000 || ms === 35_000);
		const real = await serve({ signIn: true });
		const { consumer } = await app();
		const { uri } = await real.provider.createInvitation({ scopes: [READ] });
		await consumer.pairWithInvitation(uri);
		await real.provider.stop();
		const limit = { status: 'DENIED', errorCode: 'RATE_LIMITED' };
		const pending = { status: 'PENDING', signInId: 'made-up', nonce: randomBytes(32) };
		/** @type {[string, any, number][]} the answer, and how often it is worth asking */
		const answers = [
			['a proof that does not verify', { ...pending, proof: randomBytes(32) }, 1],
			['a proof that is not one', { ...pending, proof: randomBytes(31) }, 1],
			['an id outside its alphabet', { ...pending, signInId: 'a\nb', proof: randomBytes(32) }, 1],
			['its one failure answer', { status: 'DENIED', errorCode: 'SIGN_IN_FAILED' }, 1],
			['GRANTED', { status: 'GRANTED', scopes: [READ] }, 3],
			['an expiry', { status: 'DENIED', errorCode: 'GRANT_EXPIRED' }, 3],
			['a limit without an end', { ...limit, retryAfterMs: 9_000_000n }, 2],
			['a limit that ends too late twice', { ...limit, retryAfterMs: 35_000n }, 2],
			['a limit', { ...limit, retryAfterMs: 25_000n }, 3],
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
		// Two commands each: a peer that proved nothing is waited for a minute in all, and a wait
		// that would go beyond it is not begun.
		assert.deepEqual(waits, [
			...[60_000, 60_000],
			...[35_000, 35_000],
			...[25_000, 25_000, 25_000, 25_000]
		]);
		assert.equal(key.prompts, before);
		assert.equal((await consumer.grants()).length, 1);
	});

	test('a peer that says nothing gets ten seconds, and nothing it says later counts', async (t) => {
		const { provider } = await serve({ signIn: true });
		const { consumer } = await app();
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		await consumer.pairWithInvitation(uri);
		await provider.stop();
		/** @type {string[]} */ const ends = [];
		await providerNode.handle(PROTOCOL, async (/** @type {any} */ stream) => {
			await pbStream(stream).read(messages.Request);
			stream.addEventListener('close', () => ends.push(stream.status), { once: true });
		});
		// The minute a provider has for any other answer stays what it is.
		shortLimits(t, (ms) => ms === 10_000);
		const from = Date.now();
		const waits = shortWaits(t, (ms) => ms === 60_000);
		await assert.rejects(consumer.call(peer(), 'invoice', 'status'), (e) => {
			assert.equal(/** @type {any} */ (e).signIn?.proved, false);
			return refusal('SIGN_IN_FAILED')(e);
		});
		assert.ok(Date.now() - from < 30_000, 'not a minute each');
		await until(() => ends.length === 3);
		assert.deepEqual(ends, ['reset', 'reset', 'reset']);
		assert.deepEqual(waits, [], 'the time it waits for an answer is no pause');
		assert.equal((await consumer.grants()).length, 1);
	});

	test('the other addresses of a grant come before a wait at one that proved nothing', async (t) => {
		const { provider } = await serve({ signIn: true });
		const { consumer, store } = await app();
		const { uri } = await provider.createInvitation({ scopes: [READ] });
		const { grantId } = await consumer.pairWithInvitation(uri);
		const elsewhere = await node('elsewhere');
		t.after(() => elsewhere.stop());
		const other = elsewhere.peerId.toString();
		const got = await scripted(elsewhere, (req) =>
			req.manifest
				? manifestAnswer({ signIn: true })
				: { signIn: { status: 'DENIED', errorCode: 'RATE_LIMITED', retryAfterMs: 29_500n } }
		);
		const at = await store.grants.get(`sign-in-at|${grantId}`);
		const addrs = [elsewhere.getMultiaddrs()[0].toString()];
		await store.grants.set(`sign-in-at|${grantId}`, {
			...at,
			addresses: [{ peerId: other, addrs, provedAt: Date.now(), failingSince: 0 }, ...at.addresses]
		});
		// Not 30 seconds: that is how long libp2p gives its own dials and streams.
		const waits = shortWaits(t, (ms) => ms === 29_500);
		const asked = () => got.filter(({ kind }) => kind === 'signIn').length;
		assert.deepEqual(await consumer.call(other, 'invoice', 'status'), { state: 'created' });
		assert.equal(asked(), 1);
		assert.deepEqual(waits, []);

		// With the other one gone it is waited for, a minute in all.
		await providerNode.stop();
		await assert.rejects(consumer.call(other, 'invoice', 'status'), refusal('SIGN_IN_FAILED'));
		assert.equal(asked(), 4);
		assert.deepEqual(waits, [29_500, 29_500]);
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
			signDid: (hash) => key.assert(hash)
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
