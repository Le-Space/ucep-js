// SPDX-License-Identifier: MIT
// The rules of a pairing on the provider's side (ucep-auth.md §5.1, §5.2,
// §6.1, §9), met by a client that sends each message by hand. Most hold at
// every provider, some only at one that offers sign-in: each test says at
// which. All data made up.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { pbStream } from '@libp2p/utils';
import * as draft9 from 'ucep-draft9';

import { UcepError, createProvider, memoryStore, messages, replaceProof } from '../src/index.js';
import { concat, randomBytes, sha256, utf8 } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
	PROTOCOL,
	READ,
	UP,
	UV,
	askSignIn,
	held,
	inBandByHand,
	invitationRequest,
	node,
	passkey,
	send,
	until
} from './helpers/sign-in.js';

/** @type {any} */ let providerNode;
/** @type {any} */ let consumerNode;
/** @type {any} */ let otherNode;
/** @type {any} */ let thirdNode;
/** @type {any} */ let fourthNode;
/** @type {Awaited<ReturnType<typeof passkey>>} */ let key;

before(async () => {
	providerNode = await node('provider');
	consumerNode = await node('consumer');
	otherNode = await node('other');
	thirdNode = await node('third');
	fourthNode = await node('fourth');
	key = await passkey();
});

after(async () => {
	const all = [providerNode, consumerNode, otherNode, thirdNode, fourthNode];
	await Promise.all(all.map((n) => n.stop()));
});

const me = (from = consumerNode) => from.peerId.toString();

/**
 * One PairRequest, on a connection of its own.
 *
 * @param {any} pair @param {any} [from] @param {any} [to] @param {string} [protocol]
 */
async function ask(pair, from = consumerNode, to = providerNode, protocol = PROTOCOL) {
	const connection = await from.dial(to.getMultiaddrs()[0], { force: true });
	try {
		return (await send(connection, { pair }, protocol)).pair;
	} finally {
		await connection.close();
	}
}

/** Both kinds of provider: what is said of "every provider" holds at each. */
const KINDS = /** @type {[string, boolean][]} */ ([
	['at a provider that offers sign-in', true],
	['at a provider that does not', false]
]);

/** @param {any} t @param {any} options */
async function serve(t, options) {
	const store = options.store ?? { grants: memoryStore(), invitations: memoryStore() };
	const clock = options.clock ?? { ahead: 0 };
	/** @type {any[]} */ const pending = [];
	/** What came of the approvals. @type {any[]} */ const came = [];
	const provider = createProvider({
		libp2p: providerNode,
		manifest: MANIFEST,
		commands: { status: { scope: READ, handler: () => ({ state: 'created' }) } },
		confirmInvitations: true,
		now: () => Date.now() + clock.ahead,
		...options,
		store
	});
	provider.events.addEventListener('pairing:pending', (/** @type {any} */ e) =>
		pending.push(e.detail)
	);
	provider.events.addEventListener('pairing:not-granted', (/** @type {any} */ e) =>
		came.push(e.detail)
	);
	provider.events.addEventListener('pairing:granted', () => came.push('granted'));
	/** What was taken off the human's screen. @type {any[]} */ const ended = [];
	provider.events.addEventListener('pairing:ended', (/** @type {any} */ e) => ended.push(e.detail));
	await provider.start();
	t.after(() => provider.stop());

	/** Step 1 of an in-band pairing, and the request of step 2. @param {any} [more] */
	const inBand = ({ from = consumerNode, ...more } = {}) =>
		inBandByHand((pair) => ask(pair, from), {
			providerPeerId: providerNode.peerId.toString(),
			consumerPeerId: me(from),
			key,
			covers: options.signIn,
			...more
		});
	/** An invitation, and a request with it. @param {any} [more] */
	async function invited({ scopes = [READ, CREATE], ...more } = {}) {
		const { uri, invitationId } = await provider.createInvitation({ scopes });
		const request = async (/** @type {any} */ options = {}) =>
			(await invitationRequest(providerNode, uri, { consumerPeerId: me(), key, ...options })).pair;
		const record = async () => /** @type {any} */ (await store.invitations.get(invitationId));
		return { uri, invitationId, request, record, pair: await request(more) };
	}
	return { provider, store, clock, pending, came, ended, inBand, invited };
}

/** @param {any} answer @param {string} code */
const refused = (answer, code) => {
	assert.equal(answer.status, 'DENIED');
	assert.equal(answer.errorCode, code);
};
const later = (/** @type {any} */ pair, ms = 5000) => ({
	...pair,
	timestamp: pair.timestamp + BigInt(ms)
});

describe('in-band: what is committed to in step 1', () => {
	test('at a provider that offers sign-in: nonceC and the DID of step 2', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const other = await passkey();

		const right = await s.inBand();
		assert.equal((await ask(right.reveal)).status, 'PENDING');
		assert.equal(s.pending.at(-1).sas, right.sas);
		await s.provider.deny(right.first.pairingId);

		/** @type {[string, (r: any) => any, any][]} */
		const wrong = [
			['another DID', (r) => ({ ...r, did: other.did }), {}],
			['no DID', (r) => ({ ...r, did: '', didProof: undefined }), {}],
			['a commitment to the nonce alone', (r) => r, { covers: false }],
			[
				'a nonce of 33 bytes, and the rest of the DID',
				(r) => ({
					...r,
					nonce: concat(r.nonce, utf8(r.did.slice(0, 1))),
					did: r.did.slice(1)
				}),
				{}
			]
		];
		for (const [name, change, options] of wrong) {
			const { reveal, first } = await s.inBand(options);
			refused(await ask(change(reveal)), 'COMMITMENT_MISMATCH');
			refused(await ask(reveal), 'PAIRING_UNKNOWN');
			assert.ok(first.pairingId, name);
		}
		assert.equal(s.pending.length, 1, 'the human was shown the right one only');

		// Without a DID in either step the commitment matches, and the next check refuses.
		const none = await s.inBand({ key: null });
		refused(await ask(none.reveal), 'DID_REQUIRED');
	});

	test('at a provider that does not: nonceC, as in revision 2', async (t) => {
		const s = await serve(t, { signIn: false });
		s.provider.openPairingWindow();
		// `signIn` in the request does not decide it: a consumer that can sign in always sets it.
		for (const signIn of [true, false]) {
			const { reveal, first } = await s.inBand({ signIn });
			assert.equal((await ask(reveal)).status, 'PENDING');
			await s.provider.deny(first.pairingId);
			refused(await ask(reveal), 'PAIRING_DENIED');
		}
		const covers = await s.inBand({ covers: true });
		refused(await ask(covers.reveal), 'COMMITMENT_MISMATCH');
	});

	for (const [name, signIn] of KINDS) {
		test(`${name}: a nonce that is not 32 bytes is refused, also when it is what was committed to`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			for (const length of [0, 31, 33]) {
				const { reveal } = await s.inBand({ nonceC: randomBytes(length) });
				refused(await ask(reveal), 'COMMITMENT_MISMATCH');
			}
			assert.equal(s.pending.length, 0);
		});

		test(`${name}: scopes and label of step 2 are those of step 1, the scopes as a list`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const scopes = [READ, CREATE];
			for (const change of [
				{ scopes: [CREATE, READ] },
				{ scopes: [READ] },
				{ scopes: [READ, CREATE, CREATE] },
				{ scopes: [`${READ},${CREATE}`] },
				{ label: 'Another app' }
			]) {
				const { reveal } = await s.inBand({ scopes });
				refused(await ask({ ...reveal, ...change }), 'COMMITMENT_MISMATCH');
				refused(await ask(reveal), 'PAIRING_UNKNOWN');
			}
			assert.equal(s.pending.length, 0);
			const { reveal } = await s.inBand({ scopes });
			assert.equal((await ask(reveal)).status, 'PENDING');
			assert.deepEqual(s.pending[0].scopes, scopes);
		});

		test(`${name}: a request of another peer, or for another extension, changes nothing`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const { reveal, first, sas } = await s.inBand();
			const foreign = async () => {
				refused(await ask(reveal, otherNode), 'PAIRING_UNKNOWN');
				refused(await ask({ ...reveal, extensionId: 'contacts' }), 'PAIRING_UNKNOWN');
				refused(await ask({ ...reveal, pairingId: 'made-up' }), 'PAIRING_UNKNOWN');
			};
			await foreign();
			assert.equal((await ask(reveal)).status, 'PENDING');
			await foreign();
			assert.equal((await ask(reveal)).status, 'PENDING');
			await s.provider.approve(first.pairingId, { code: sas });
			await foreign();
			assert.equal((await ask(reveal)).status, 'GRANTED');
		});

		test(`${name}: ten pairings are started in a window, and the next in a new one`, async (t) => {
			const s = await serve(t, { signIn });
			/** @type {any[]} */ const usedUp = [];
			s.provider.events.addEventListener('pairing:window-used-up', (/** @type {any} */ e) =>
				usedUp.push(e.detail)
			);
			s.provider.openPairingWindow();
			// Refused before a nonceP is given: none of these counts.
			refused(
				await s.inBand({ scopes: ['invoice:document:write'] }).then((x) => x.first),
				'SCOPE_NOT_OFFERED'
			);
			const short = { extensionId: 'invoice', scopes: [READ], signIn: true };
			refused(await ask({ ...short, commitment: randomBytes(31) }), 'COMMITMENT_MISMATCH');
			for (let i = 0; i < 10; i++) {
				const { reveal, first } = await s.inBand();
				assert.equal(first.status, 'PENDING', `pairing ${i + 1}`);
				if (i === 0) {
					refused((await s.inBand()).first, 'RATE_LIMITED'); // one per peer: not counted either
				}
				// Whatever becomes of it: it fails, or the human declines it.
				if (i % 2) await ask({ ...reveal, label: 'Another' });
				else {
					await ask(reveal);
					await s.provider.deny(first.pairingId);
					await ask(reveal);
				}
			}
			assert.deepEqual(usedUp, [], 'ten may be what the human needs');
			refused((await s.inBand()).first, 'RATE_LIMITED');
			refused((await s.inBand({ from: otherNode })).first, 'RATE_LIMITED');
			// Time does not bring them back, a new window does.
			s.clock.ahead = 60_000;
			refused((await s.inBand()).first, 'RATE_LIMITED');
			assert.deepEqual(usedUp, [{ started: 10 }], 'the app is told, once per window');
			s.provider.openPairingWindow();
			// The tenth one still waits: its peer is refused for that, and the window is used up too.
			for (let i = 1; i <= 10; i++) {
				const { reveal, first } = await s.inBand();
				assert.equal(first.status, 'PENDING');
				if (i < 10) await ask({ ...reveal, nonce: randomBytes(32) });
			}
			refused((await s.inBand()).first, 'RATE_LIMITED');
			assert.equal(usedUp.length, 2);
		});
	}
});

describe('in-band: three pairings that wait keep a further one out', () => {
	for (const [name, signIn] of KINDS) {
		/** @param {any} t */
		async function crowded(t) {
			const s = await serve(t, { signIn });
			/** What the app was told. @type {any[]} */ const told = [];
			for (const type of ['pairing:waiting-full', 'pairing:window-used-up']) {
				s.provider.events.addEventListener(type, (/** @type {any} */ e) =>
					told.push([type, e.detail])
				);
			}
			return { ...s, told };
		}
		const full = (/** @type {number} */ shown) => ['pairing:waiting-full', { waiting: 3, shown }];

		test(`${name}: the human is told, once per window`, async (t) => {
			const s = await crowded(t);
			s.provider.openPairingWindow();
			const mine = await s.inBand();
			const shown = await s.inBand({ from: otherNode });
			await ask(mine.reveal);
			await ask(shown.reveal, otherNode);
			assert.equal((await s.inBand({ from: thirdNode })).first.status, 'PENDING');
			// Not kept out by the others: one that waits already, and one refused for its scopes.
			refused((await s.inBand()).first, 'RATE_LIMITED');
			const scopes = ['invoice:document:write'];
			refused((await s.inBand({ from: fourthNode, scopes })).first, 'SCOPE_NOT_OFFERED');
			assert.deepEqual(s.told, []);

			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			assert.deepEqual(s.told, [full(2)]);
			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			assert.equal(s.told.length, 1);

			// The human declines one they do not know, and the app they started gets in.
			await s.provider.deny(shown.first.pairingId);
			const late = await s.inBand({ from: fourthNode });
			assert.equal((await ask(late.reveal, fourthNode)).status, 'PENDING');
			refused((await s.inBand({ from: otherNode })).first, 'RATE_LIMITED');
			assert.equal(s.told.length, 1, 'the same window');
			s.provider.openPairingWindow();
			refused((await s.inBand({ from: otherNode })).first, 'RATE_LIMITED');
			assert.deepEqual(s.told, [full(2), full(2)], 'what was declined does not count');
		});

		test(`${name}: also when none of the three was shown: they end by themselves`, async (t) => {
			const s = await crowded(t);
			s.provider.openPairingWindow(10 * 60_000);
			for (const from of [consumerNode, otherNode, thirdNode]) await s.inBand({ from });
			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			assert.deepEqual(s.told, [full(0)]);
			assert.deepEqual(s.pending, []);
			s.clock.ahead = 2 * 60_000 + 1000;
			assert.equal((await s.inBand({ from: fourthNode })).first.status, 'PENDING');
		});

		test(`${name}: in a window that is used up, only that is told`, async (t) => {
			const s = await crowded(t);
			s.provider.openPairingWindow();
			for (let i = 0; i < 7; i++) {
				const { reveal } = await s.inBand();
				await ask({ ...reveal, label: 'Another' });
			}
			for (const from of [consumerNode, otherNode, thirdNode]) await s.inBand({ from });
			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			assert.deepEqual(s.told, [['pairing:window-used-up', { started: 10 }]]);
			// A new window lets ten more in, but the three still wait.
			s.provider.openPairingWindow();
			refused((await s.inBand({ from: fourthNode })).first, 'RATE_LIMITED');
			assert.deepEqual(s.told.slice(1), [full(0)]);
		});
	}
});

describe('in-band: what is granted is what the human was shown', () => {
	for (const [name, signIn] of KINDS) {
		test(`${name}: another request ends the pairing that waits`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const other = await passkey();
			const changes = /** @type {((r: any) => any)[]} */ ([
				async (r) => ({ ...r, didProof: await key.assert(randomBytes(32)) }),
				(r) => ({ ...r, did: other.did }),
				(r) => ({ ...r, did: '', didProof: undefined }),
				(r) => ({ ...r, scopes: [CREATE] }),
				(r) => ({ ...r, nonce: randomBytes(32) }),
				(r) => ({ ...r, signIn: false }),
				(r) => ({ ...r, replaceGrantId: 'made-up', replaceProof: randomBytes(32) })
			]);
			for (const change of changes) {
				const { reveal, first, sas } = await s.inBand();
				assert.equal((await ask(reveal)).status, 'PENDING');
				assert.equal((await ask(later(reveal))).status, 'PENDING', 'a repeat');
				refused(await ask(await change(reveal)), 'COMMITMENT_MISMATCH');
				refused(await ask(reveal), 'PAIRING_UNKNOWN');
				await assert.rejects(s.provider.approve(first.pairingId, { code: sas }));
			}
			assert.equal(s.pending.length, changes.length, 'each was shown once');
			assert.deepEqual(await s.provider.grants(), []);
		});

		test(`${name}: once approved, another request changes nothing`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const { reveal, first, sas } = await s.inBand();
			await ask(reveal);
			await s.provider.approve(first.pairingId, { code: sas });
			refused(await ask({ ...reveal, label: 'Another app' }), 'PAIRING_UNKNOWN');
			refused(
				await ask({ ...reveal, didProof: await key.assert(randomBytes(32)) }),
				'PAIRING_UNKNOWN'
			);
			const granted = await ask(later(reveal));
			assert.equal(granted.status, 'GRANTED');
			assert.equal((await s.provider.grants()).length, 1);
			const again = await ask(reveal);
			if (signIn) assert.deepEqual(again, granted);
			else refused(again, 'PAIRING_UNKNOWN');
		});

		test(`${name}: two different reveals at the same time are taken one after the other`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const { reveal } = await s.inBand();
			const second = { ...reveal, didProof: await key.assert(await sha256(utf8('no matter'))) };
			// The second one's proof does not verify. Were both taken as the first reveal, the human
			// could be shown a pairing that the other one has ended.
			const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
			const answers = await Promise.all(
				[reveal, second].map(async (pair) => (await send(connection, { pair })).pair)
			);
			await connection.close();
			if (answers[0].status === 'PENDING') {
				refused(answers[1], 'COMMITMENT_MISMATCH');
				assert.equal(s.pending.length, 1);
			} else {
				refused(answers[1], 'DID_SIGNATURE_INVALID');
				refused(answers[0], 'PAIRING_UNKNOWN');
				assert.equal(s.pending.length, 0);
			}
			refused(await ask(reveal), 'PAIRING_UNKNOWN');
		});
	}
});

describe('in-band: how long an answer is repeated', () => {
	test('at a provider that offers sign-in: two minutes from the approval, and again from the grant', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const { reveal, first, sas } = await s.inBand();
		await ask(reveal);
		s.clock.ahead = 110_000;
		await s.provider.approve(first.pairingId, { code: sas });
		assert.deepEqual(await s.provider.grants(), [], 'nobody fetched it yet');
		// The two minutes of the pending pairing end in between.
		s.clock.ahead = 225_000;
		const granted = await ask(reveal);
		assert.equal(granted.status, 'GRANTED');
		s.clock.ahead = 340_000;
		assert.deepEqual(await ask(later(reveal)), granted);
		s.clock.ahead = 347_000;
		refused(await ask(reveal), 'PAIRING_UNKNOWN');
		assert.equal((await s.provider.grants()).length, 1);
	});

	test('… nobody came for it: nothing was granted', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const { reveal, first, sas } = await s.inBand();
		await ask(reveal);
		s.clock.ahead = 110_000;
		await s.provider.approve(first.pairingId, { code: sas });
		s.clock.ahead = 225_000;
		// Approved once more, as by a second click: the time does not begin again.
		await s.provider.approve(first.pairingId, { code: sas });
		s.clock.ahead = 232_000;
		refused(await ask(reveal), 'PAIRING_UNKNOWN');
		assert.deepEqual(await s.provider.grants(), []);
	});

	test('… and a refusal as long, to its own request only', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const { reveal, first, sas } = await s.inBand();
		await ask(reveal);
		s.clock.ahead = 110_000;
		await s.provider.deny(first.pairingId);
		await assert.rejects(s.provider.approve(first.pairingId, { code: sas }));
		for (const ahead of [110_000, 170_000, 225_000]) {
			s.clock.ahead = ahead;
			refused(await ask(later(reveal)), 'PAIRING_DENIED');
			refused(await ask({ ...reveal, label: 'Another' }), 'PAIRING_UNKNOWN');
			refused(await ask(reveal, otherNode), 'PAIRING_UNKNOWN');
		}
		s.clock.ahead = 232_000;
		refused(await ask(reveal), 'PAIRING_UNKNOWN');
		assert.deepEqual(await s.provider.grants(), []);
	});

	test('… also of a replacement that was refused at its approval', async (t) => {
		const s = await serve(t, { signIn: true, confirmInvitations: false });
		const { pair } = await s.invited();
		const old = held(await ask(pair));
		s.provider.openPairingWindow();
		const { reveal, first, sas, transcript } = await s.inBand();
		const named = {
			...reveal,
			replaceGrantId: old.grantId,
			replaceProof: await replaceProof(old.secret, transcript)
		};
		assert.equal((await ask(named)).status, 'PENDING');
		assert.equal(s.pending[0].replaces, old.grantId);
		await s.provider.revoke(old.grantId);
		assert.equal((await ask(named)).status, 'PENDING', 'looked at again at the approval');
		await assert.rejects(
			s.provider.approve(first.pairingId, { code: sas }),
			(e) => e instanceof UcepError && e.code === 'REPLACE_REFUSED'
		);
		for (let i = 0; i < 2; i++) refused(await ask(named), 'REPLACE_REFUSED');
		s.clock.ahead = 121_000;
		refused(await ask(named), 'PAIRING_UNKNOWN');
	});

	test('at a provider that does not offer sign-in: once, as in revision 2', async (t) => {
		const s = await serve(t, { signIn: false });
		s.provider.openPairingWindow();
		const declined = await s.inBand();
		await ask(declined.reveal);
		await s.provider.deny(declined.first.pairingId);
		refused(await ask(declined.reveal), 'PAIRING_DENIED');
		refused(await ask(declined.reveal), 'PAIRING_UNKNOWN');
		const late = await s.inBand();
		await ask(late.reveal);
		s.clock.ahead = 110_000;
		await s.provider.approve(late.first.pairingId, { code: late.sas });
		s.clock.ahead = 121_000;
		refused(await ask(late.reveal), 'PAIRING_UNKNOWN');
		assert.deepEqual(await s.provider.grants(), []);
	});
});

describe('at a provider that offers sign-in: a grant is made when it is fetched', () => {
	/** An approved pairing in either mode. @param {any} s @param {boolean} inBand @param {any} [old] */
	async function approved(s, inBand, old) {
		/** @type {any} */ let made;
		if (inBand) {
			s.provider.openPairingWindow();
			const { reveal, first, sas, transcript } = await s.inBand();
			made = { pair: reveal, id: first.pairingId, sas, transcript };
		} else {
			const { uri, invitationId } = await s.provider.createInvitation({ scopes: [READ] });
			const by = { consumerPeerId: me(), key };
			made = { ...(await invitationRequest(providerNode, uri, by)), id: invitationId };
		}
		if (old) {
			made.pair.replaceGrantId = old.grantId;
			made.pair.replaceProof = await replaceProof(old.secret, made.transcript);
		}
		assert.equal((await ask(made.pair)).status, 'PENDING');
		const { sas } = s.pending.at(-1);
		await s.provider.approve(made.id, { code: sas });
		return made;
	}
	/** A grant to replace. @param {any} s */
	async function first(s) {
		const { pair } = await approved(s, false);
		return held(await ask(pair));
	}
	const MODES = /** @type {[string, boolean][]} */ ([
		['with an invitation', false],
		['in-band', true]
	]);
	const over = (/** @type {boolean} */ inBand) => (inBand ? 'PAIRING_UNKNOWN' : 'INVITATION_USED');
	const ids = async (/** @type {any} */ s) =>
		(await s.provider.grants()).map((/** @type {any} */ g) => g.grantId);

	for (const [mode, inBand] of MODES) {
		test(`${mode}: until then the grant it replaces serves as before`, async (t) => {
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			const signsIn = async () => {
				const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], {
					force: true
				});
				try {
					return (await askSignIn(connection, old, { consumerPeerId: me() })).answer.status;
				} finally {
					await connection.close();
				}
			};
			const lapsed = await approved(s, inBand, old);
			assert.equal(await signsIn(), 'PENDING');
			s.clock.ahead = 121_000;
			refused(await ask(lapsed.pair), over(inBand));
			assert.deepEqual(await ids(s), [old.grantId], 'nobody came: the old one stays');

			const { pair } = await approved(s, inBand, old);
			assert.deepEqual(await ids(s), [old.grantId]);
			const granted = await ask(pair);
			assert.equal(granted.status, 'GRANTED');
			assert.equal(granted.replacedProof.length, 32);
			assert.deepEqual(await ids(s), [granted.grantId]);
			assert.equal(await signsIn(), 'DENIED');
		});

		test(`${mode}: the grant it replaces went after the approval: refused, and nothing is granted`, async (t) => {
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			const { pair } = await approved(s, inBand, old);
			await s.provider.revoke(old.grantId);
			for (let i = 0; i < 2; i++) refused(await ask(pair), 'REPLACE_REFUSED');
			s.clock.ahead = 119_000;
			refused(await ask(pair), 'REPLACE_REFUSED');
			s.clock.ahead = 122_000;
			refused(await ask(pair), over(inBand));
			assert.deepEqual(await ids(s), []);
		});

		test(`${mode}: several requests at once make one grant`, async (t) => {
			const s = await serve(t, { signIn: true });
			const { pair } = await approved(s, inBand);
			const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
			const answers = await Promise.all(
				[0, 1, 2].map(async (i) => (await send(connection, { pair: later(pair, i) })).pair)
			);
			await connection.close();
			assert.equal(answers[0].status, 'GRANTED');
			assert.deepEqual(answers[1], answers[0]);
			assert.deepEqual(answers[2], answers[0]);
			assert.deepEqual(await ids(s), [answers[0].grantId]);
		});

		test(`${mode}: none for a request whose stream was reset`, async (t) => {
			// A store that takes its time, so that the reset is there before the grant would be made.
			const store = { grants: memoryStore(), invitations: memoryStore() };
			let slow = false;
			let reads = 0;
			for (const one of [store.grants, store.invitations]) {
				const get = one.get.bind(one);
				one.get = async (/** @type {string} */ k) => {
					if (slow) {
						reads++;
						await new Promise((r) => setTimeout(r, 100));
					}
					return get(k);
				};
			}
			const s = await serve(t, { signIn: true, store });
			const old = await first(s);
			const { pair } = await approved(s, inBand, old);
			slow = true;
			const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
			const stream = await connection.newStream(PROTOCOL);
			await pbStream(stream).write({ pair }, messages.Request);
			await until(() => reads > 0);
			stream.abort(new Error('the app was suspended'));
			await new Promise((r) => setTimeout(r, 500));
			slow = false;
			assert.deepEqual(await ids(s), [old.grantId]);
			await connection.close();
			const granted = await ask(pair);
			assert.equal(granted.status, 'GRANTED');
			assert.deepEqual(await ids(s), [granted.grantId]);
		});

		test(`${mode}: the answer outlives a restart of the provider's app`, async (t) => {
			const store = { grants: memoryStore(), invitations: memoryStore() };
			const clock = { ahead: 0 };
			const s = await serve(t, { signIn: true, store, clock });
			const old = await first(s);
			const { pair } = await approved(s, inBand, old);
			const granted = await ask(pair);
			await s.provider.stop();
			const noted = async () =>
				(await store.invitations.values()).filter((/** @type {any} */ a) => a.answerOf).length;
			// No second copy of the secret is written for it.
			const written = JSON.stringify(await store.invitations.values());
			assert.ok(!written.includes(Buffer.from(granted.grantSecret).toString('hex')));

			const again = await serve(t, { signIn: true, store, clock });
			assert.deepEqual(await ask(later(pair)), granted);
			refused(await ask({ ...pair, label: 'Another' }), over(inBand));
			refused(await ask(pair, otherNode), over(inBand));
			await again.provider.stop();
			clock.ahead = 121_000;
			const late = await serve(t, { signIn: true, store, clock });
			refused(await ask(pair), over(inBand));
			assert.equal(await noted(), 0, 'and is gone after its time');
			await late.provider.stop();
		});
	}

	/** Let the timers of two minutes come early. What they do then is up to the clock. @param {any} t */
	function hurry(t) {
		const real = globalThis.setTimeout;
		t.mock.method(
			globalThis,
			'setTimeout',
			(/** @type {any} */ fn, /** @type {any} */ ms, /** @type {any[]} */ ...args) =>
				real(fn, ms > 115_000 && ms < 121_000 ? 20 : ms, ...args)
		);
	}

	for (const [mode, inBand] of MODES) {
		test(`${mode}: an approval that waits is listed, and gone with its grant`, async (t) => {
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			s.came.length = 0;
			assert.deepEqual(await s.provider.approvals(), []);
			const { pair, id } = await approved(s, inBand, old);
			const [waits, ...more] = await s.provider.approvals();
			const { sas: _sas, ...asked } = s.pending.at(-1);
			assert.deepEqual(more, []);
			assert.ok(Math.abs(waits.until - Date.now() - 120_000) < 5000);
			assert.deepEqual(waits, { ...asked, until: waits.until });
			assert.equal(waits.id, id);
			assert.equal(waits.replaces, old.grantId);
			assert.ok(!('secretHex' in waits));
			/** @type {any} */ let atTheEvent;
			s.provider.events.addEventListener('pairing:granted', () => {
				atTheEvent = s.provider.approvals();
			});
			assert.equal((await ask(pair)).status, 'GRANTED');
			assert.deepEqual(await atTheEvent, [], 'also when the app looks at the event');
			assert.deepEqual(await s.provider.approvals(), []);
			assert.deepEqual(s.came, ['granted']);
		});

		test(`${mode}: the human takes an approval back`, async (t) => {
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			s.came.length = 0;
			const { pair, id, sas } = await approved(s, inBand, old);
			s.clock.ahead = 100_000;
			assert.equal(await s.provider.deny(id), true);
			assert.deepEqual(await s.provider.approvals(), []);
			assert.equal(await s.provider.deny(id), false);
			await assert.rejects(s.provider.approve(id, { code: s.pending.at(-1).sas ?? sas }));
			// Told for two minutes from then on, and nothing of the old grant has changed.
			for (const ahead of [100_000, 215_000]) {
				s.clock.ahead = ahead;
				refused(await ask(pair), 'PAIRING_DENIED');
			}
			s.clock.ahead = 222_000;
			refused(await ask(pair), over(inBand));
			assert.deepEqual(await ids(s), [old.grantId]);
			assert.deepEqual(s.came, [], 'who took it back need not be told');
		});

		test(`${mode}: too late to take it back once the grant is made`, async (t) => {
			// A store that takes its time, so that the human can come while the grant is being made.
			const store = { grants: memoryStore(), invitations: memoryStore() };
			let slow = false;
			let writes = 0;
			const set = store.grants.set.bind(store.grants);
			store.grants.set = async (/** @type {string} */ k, /** @type {any} */ v) => {
				if (slow) {
					writes++;
					await new Promise((r) => setTimeout(r, 100));
				}
				return set(k, v);
			};
			const s = await serve(t, { signIn: true, store });
			const { pair, id } = await approved(s, inBand);
			slow = true;
			const asking = ask(pair);
			await until(() => writes > 0);
			assert.equal(await s.provider.deny(id), false);
			slow = false;
			const answer = await asking;
			assert.equal(answer.status, 'GRANTED');
			assert.deepEqual(await ask(pair), answer);
			assert.deepEqual(await ids(s), [answer.grantId]);

			const next = await approved(s, inBand);
			const granted = await ask(next.pair);
			assert.equal(await s.provider.deny(next.id), false);
			assert.deepEqual(await ask(next.pair), granted);
			assert.ok((await ids(s)).includes(granted.grantId));
		});

		test(`${mode}: the human is told when nobody came, also when nobody asks`, async (t) => {
			hurry(t);
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			s.came.length = 0;
			const { id } = await approved(s, inBand, old);
			await new Promise((r) => setTimeout(r, 200));
			assert.equal((await s.provider.approvals()).length, 1, 'not before its time');
			assert.deepEqual(s.came, []);
			s.clock.ahead = 121_000;
			await until(() => s.came.length > 0);
			const [told] = s.came;
			assert.equal(told.reason, 'not-fetched');
			assert.equal(told.id, id);
			assert.equal(told.replaces, old.grantId);
			assert.equal(told.label, s.pending.at(-1).label);
			assert.deepEqual(await s.provider.approvals(), []);
			await new Promise((r) => setTimeout(r, 200));
			assert.equal(s.came.length, 1, 'once');
			assert.deepEqual(await ids(s), [old.grantId]);
		});

		test(`${mode}: … once also when its consumer comes too late`, async (t) => {
			const s = await serve(t, { signIn: true });
			const { pair, id } = await approved(s, inBand);
			s.clock.ahead = 121_000;
			// Another pairing that begins does not end it unseen.
			s.provider.openPairingWindow();
			await s.inBand({ from: otherNode });
			assert.deepEqual(await s.provider.approvals(), []);
			for (let i = 0; i < 2; i++) refused(await ask(pair), over(inBand));
			assert.deepEqual(
				s.came.map(({ id, reason }) => [id, reason]),
				[[id, 'not-fetched']]
			);
		});

		test(`${mode}: … and when the grant it was to replace is gone`, async (t) => {
			const s = await serve(t, { signIn: true });
			const old = await first(s);
			s.came.length = 0;
			const { pair, id } = await approved(s, inBand, old);
			await s.provider.revoke(old.grantId);
			for (let i = 0; i < 2; i++) refused(await ask(pair), 'REPLACE_REFUSED');
			assert.deepEqual(
				s.came.map(({ id, reason, replaces }) => [id, reason, replaces]),
				[[id, 'replace-refused', old.grantId]]
			);
			assert.deepEqual(await s.provider.approvals(), []);
		});
	}

	test('the human is told before the trace of an approval is removed', async (t) => {
		for (const [mode, inBand] of MODES) {
			for (const gone of [false, true]) {
				const s = await serve(t, { signIn: true });
				const old = await first(s);
				const { pair, id } = await approved(s, inBand, old);
				/** What the store held when they were told. @type {Promise<any[]>[]} */ const at = [];
				s.provider.events.addEventListener('pairing:not-granted', () =>
					at.push(s.store.invitations.values())
				);
				if (gone) await s.provider.revoke(old.grantId);
				else s.clock.ahead = 121_000;
				refused(await ask(pair), gone ? 'REPLACE_REFUSED' : over(inBand));
				const trace = (/** @type {any} */ r) =>
					r.approval?.id === id || (r.invitationId === id && r.state === 'pending');
				assert.equal(at.length, 1);
				assert.ok((await at[0]).some(trace), `${mode}, ${gone}: then`);
				assert.ok(!(await s.store.invitations.values()).some(trace), `${mode}, ${gone}: now`);
				await s.provider.stop();
			}
		}
	});

	test('an approval and a restart: with an invitation it waits on, in-band it ends', async (t) => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const clock = { ahead: 0 };
		const one = await serve(t, { signIn: true, store, clock });
		const waits = await approved(one, false);
		const inMemory = await approved(one, true);
		const listed = await one.provider.approvals();
		assert.deepEqual(
			listed.map((/** @type {any} */ a) => a.id),
			[waits.id, inMemory.id]
		);
		await one.provider.stop();
		assert.deepEqual(
			one.came.map(({ id, reason }) => [id, reason]),
			[[inMemory.id, 'not-fetched']]
		);

		clock.ahead = 60_000;
		const two = await serve(t, { signIn: true, store, clock });
		assert.deepEqual(await two.provider.approvals(), [listed[0]]);
		// Its consumer is not needed for that: this run never saw the request.
		assert.equal(await two.provider.deny(waits.id), true);
		refused(await ask(waits.pair), 'PAIRING_DENIED');
		const next = await approved(two, false);
		await two.provider.stop();

		clock.ahead = 181_000;
		const three = await serve(t, { signIn: true, store, clock });
		assert.deepEqual(
			three.came.map(({ id, reason }) => [id, reason]),
			[[next.id, 'not-fetched']],
			'told at the start when it ended meanwhile'
		);
		assert.deepEqual(await three.provider.approvals(), []);
		// What the human was shown does not stay in the store.
		const left = JSON.stringify(await store.invitations.values());
		assert.ok(!left.includes('"asked"'));
	});

	/** A store that keeps nothing any more once its app has ended. */
	function crashing() {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const app = { store, ended: false };
		for (const one of [store.grants, store.invitations]) {
			for (const name of /** @type {('set' | 'delete')[]} */ (['set', 'delete'])) {
				const before = /** @type {any} */ (one[name].bind(one));
				one[name] = async (/** @type {any[]} */ ...args) =>
					app.ended ? undefined : before(...args);
			}
		}
		return app;
	}

	for (const [mode, inBand] of MODES) {
		test(`${mode}: the app ended without a stop: the human is told after its time`, async (t) => {
			hurry(t);
			const app = crashing();
			const clock = { ahead: 0 };
			const one = await serve(t, { signIn: true, store: app.store, clock });
			const { id } = await approved(one, inBand);
			app.ended = true;
			await one.provider.stop();
			app.ended = false;

			clock.ahead = 1_000;
			const two = await serve(t, { signIn: true, store: app.store, clock });
			assert.equal((await two.provider.approvals()).length, inBand ? 0 : 1);
			await new Promise((r) => setTimeout(r, 100));
			assert.deepEqual(two.came, [], 'not before its time');
			clock.ahead = 121_000;
			await until(() => two.came.length > 0);
			const told = two.came.map(({ id, reason, label }) => [id, reason, label]);
			assert.deepEqual(told, [[id, 'not-fetched', one.pending[0].label]]);
			await two.provider.stop();
			const three = await serve(t, { signIn: true, store: app.store, clock });
			assert.deepEqual(three.came, [], 'and once');
			const left = await app.store.invitations.values();
			assert.ok(!JSON.stringify(left).includes(told[0][2]), 'nothing of it is left');
		});

		test(`${mode}: … or right after it made the grant: that is not told as lapsed`, async (t) => {
			for (const ahead of [1_000, 125_000]) {
				const app = crashing();
				const clock = { ahead: 0 };
				const one = await serve(t, { signIn: true, store: app.store, clock });
				one.provider.events.addEventListener('pairing:granted', () => (app.ended = true));
				const { pair } = await approved(one, inBand);
				const granted = await ask(pair);
				await one.provider.stop();
				app.ended = false;

				clock.ahead = ahead;
				const two = await serve(t, { signIn: true, store: app.store, clock });
				assert.deepEqual(two.came, []);
				assert.deepEqual(await two.provider.approvals(), []);
				assert.deepEqual(await ids(two), [granted.grantId]);
				if (ahead < 120_000) assert.deepEqual(await ask(pair), granted);
				else refused(await ask(pair), over(inBand));
				await two.provider.stop();
			}
		});
	}

	test('an invitation that is cancelled ends the pairing with it, and no grant', async (t) => {
		const s = await serve(t, { signIn: true });
		const open = await s.invited();
		await s.provider.cancelInvitation(open.invitationId);
		refused(await ask(open.pair), 'INVITATION_UNKNOWN');

		const waits = await s.invited();
		await ask(waits.pair);
		await s.provider.cancelInvitation(waits.invitationId);
		refused(await ask(waits.pair), 'INVITATION_USED');
		await assert.rejects(
			s.provider.approve(waits.invitationId, { code: s.pending.at(-1).sas }),
			/No pairing waits/
		);

		const yes = await approved(s, false);
		await s.provider.cancelInvitation(yes.id);
		assert.deepEqual(await s.provider.approvals(), []);
		refused(await ask(yes.pair), 'INVITATION_USED');
		assert.deepEqual(s.came, []);

		const done = await approved(s, false);
		const granted = await ask(done.pair);
		await s.provider.cancelInvitation(done.id);
		assert.deepEqual(await ask(done.pair), granted, 'its answer may have been lost');
		assert.deepEqual(await ids(s), [granted.grantId]);
	});

	test('in-band: an approval does not keep its peer from pairing again', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const one = await s.inBand();
		await ask(one.reveal);
		await s.provider.approve(one.first.pairingId, { code: one.sas });
		refused((await s.inBand()).first, 'PAIRING_DISABLED');
		// The one that was approved waits for its consumer only: another may be started.
		s.provider.openPairingWindow();
		assert.equal((await s.inBand()).first.status, 'PENDING');
		assert.equal((await ask(one.reveal)).status, 'GRANTED');
	});

	test('the secret of an invitation goes when it ends, also when nobody used it', async (t) => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		const clock = { ahead: 0 };
		const s = await serve(t, { signIn: true, store, clock });
		const { record } = await s.invited();
		const kept = await s.invited();
		assert.equal((await record()).secretHex.length, 64);
		clock.ahead = 601_000;
		const fresh = await s.invited();
		assert.equal((await record()).secretHex, '', 'when the next one is made');
		refused(await ask(kept.pair), 'INVITATION_EXPIRED');
		clock.ahead = 1_300_000;
		await s.provider.stop();
		await s.provider.start();
		assert.equal((await fresh.record()).secretHex, '', 'and at a start');
		refused(await ask(fresh.pair), 'INVITATION_EXPIRED');
	});
});

describe('in-band: the first approval ends what else waits', () => {
	const wrong = (/** @type {string} */ sas) => (sas === '000000' ? '000001' : '000000');

	for (const [kind, signIn] of KINDS) {
		test(`${kind}: whether it was shown or only began, and its human is told`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const mine = await s.inBand();
			const shown = await s.inBand({ from: otherNode, label: 'Another app' });
			const begun = await s.inBand({ from: thirdNode });
			await ask(mine.reveal);
			await ask(shown.reveal, otherNode);
			assert.equal(s.pending.length, 2);

			await assert.rejects(s.provider.approve(mine.first.pairingId, { code: '' }));
			await assert.rejects(s.provider.approve(mine.first.pairingId, { code: wrong(mine.sas) }));
			assert.equal((await ask(shown.reveal, otherNode)).status, 'PENDING', 'no approval yet');
			assert.deepEqual(s.ended, []);

			await s.provider.approve(mine.first.pairingId, { code: mine.sas });
			assert.deepEqual(s.ended, [
				{
					mode: 'in-band',
					id: shown.first.pairingId,
					peerId: me(otherNode),
					label: 'Another app',
					did: key.did,
					reason: 'another-approved'
				}
			]);
			refused(await ask(shown.reveal, otherNode), 'PAIRING_UNKNOWN');
			refused(await ask(begun.reveal, thirdNode), 'PAIRING_UNKNOWN');
			assert.equal(s.pending.length, 2, 'the third one is not shown any more');
			for (const { first, sas } of [shown, begun]) {
				await assert.rejects(
					s.provider.approve(first.pairingId, { code: sas }),
					/No pairing waits/
				);
			}
			refused((await s.inBand({ from: otherNode })).first, 'PAIRING_DISABLED');
			assert.equal((await ask(mine.reveal)).status, 'GRANTED');
			assert.equal((await s.provider.grants()).length, 1);
			assert.equal(s.ended.length, 1);
		});

		test(`${kind}: invitations and what was decided before stay as they are`, async (t) => {
			const s = await serve(t, { signIn });
			const { pair, invitationId } = await s.invited();
			await ask(pair);
			s.provider.openPairingWindow();
			const early = await s.inBand({ from: otherNode });
			await ask(early.reveal, otherNode);
			await s.provider.approve(early.first.pairingId, { code: early.sas });

			s.provider.openPairingWindow();
			const no = await s.inBand({ from: thirdNode });
			await ask(no.reveal, thirdNode);
			await s.provider.deny(no.first.pairingId);
			const mine = await s.inBand();
			await ask(mine.reveal);
			await s.provider.approve(mine.first.pairingId, { code: mine.sas });

			assert.deepEqual(s.ended, []);
			refused(await ask(no.reveal, thirdNode), 'PAIRING_DENIED');
			assert.equal((await ask(early.reveal, otherNode)).status, 'GRANTED');
			assert.equal((await ask(mine.reveal)).status, 'GRANTED');
			assert.equal((await ask(pair)).status, 'PENDING');

			// Nor does the approval of an invitation end what waits in-band.
			s.provider.openPairingWindow();
			const next = await s.inBand({ from: otherNode });
			await ask(next.reveal, otherNode);
			await s.provider.approve(invitationId, { code: s.pending[0].sas });
			assert.equal((await ask(pair)).status, 'GRANTED');
			assert.equal((await ask(next.reveal, otherNode)).status, 'PENDING');
			assert.deepEqual(s.ended, []);
		});

		test(`${kind}: also at the other extensions of the same node`, async (t) => {
			const s = await serve(t, { signIn });
			const id = 'contacts';
			const manifest = { ...MANIFEST, id, scopes: [{ name: 'contacts:card:read' }] };
			/** @param {any} libp2p */
			const beside = async (libp2p) => {
				const other = createProvider({ libp2p, manifest, commands: {}, signIn });
				/** @type {any[]} */ const ended = [];
				other.events.addEventListener('pairing:ended', (/** @type {any} */ e) =>
					ended.push(e.detail.id)
				);
				await other.start();
				t.after(() => other.stop());
				other.openPairingWindow();
				const to = (/** @type {any} */ pair) => ask(pair, otherNode, libp2p, other.protocol);
				const pairing = await inBandByHand(to, {
					providerPeerId: me(libp2p),
					consumerPeerId: me(otherNode),
					key,
					covers: signIn,
					extensionId: id,
					scopes: ['contacts:card:read']
				});
				const again = () => to(pairing.reveal);
				assert.equal((await again()).status, 'PENDING');
				return { other, ended, again, id: pairing.first.pairingId };
			};
			const same = await beside(providerNode);
			const elsewhere = await beside(thirdNode);
			s.provider.openPairingWindow();
			const mine = await s.inBand();
			await ask(mine.reveal);
			await s.provider.approve(mine.first.pairingId, { code: mine.sas });
			refused(await same.again(), 'PAIRING_UNKNOWN');
			assert.deepEqual(same.ended, [same.id]);
			assert.equal((await elsewhere.again()).status, 'PENDING', 'another node is another provider');
			assert.deepEqual(elsewhere.ended, []);
			assert.equal((await ask(mine.reveal)).status, 'GRANTED');
		});

		test(`${kind}: approved twice, it ends nothing of a later window`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const mine = await s.inBand();
			await ask(mine.reveal);
			await s.provider.approve(mine.first.pairingId, { code: mine.sas });
			s.provider.openPairingWindow();
			const next = await s.inBand({ from: otherNode });
			await ask(next.reveal, otherNode);
			await s.provider.approve(mine.first.pairingId, { code: mine.sas });
			assert.equal((await ask(next.reveal, otherNode)).status, 'PENDING');
			assert.equal((await s.inBand({ from: thirdNode })).first.status, 'PENDING');
		});

		test(`${kind}: of two approvals at once only one holds`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const both = [await s.inBand(), await s.inBand({ from: otherNode })];
			await ask(both[0].reveal);
			await ask(both[1].reveal, otherNode);
			const done = await Promise.allSettled(
				both.map(({ first, sas }) => s.provider.approve(first.pairingId, { code: sas }))
			);
			assert.deepEqual(done.map((d) => d.status).sort(), ['fulfilled', 'rejected']);
			const answers = [await ask(both[0].reveal), await ask(both[1].reveal, otherNode)];
			const held = done.findIndex((d) => d.status === 'fulfilled');
			assert.equal(answers[held].status, 'GRANTED');
			refused(answers[1 - held], 'PAIRING_UNKNOWN');
			assert.equal((await s.provider.grants()).length, 1);
		});

		test(`${kind}: one whose proofs are being checked is not shown`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			const mine = await s.inBand();
			const slow = await s.inBand({ from: otherNode });
			await ask(mine.reveal);
			// The approval comes between two steps of checking the other one's DID proof.
			const { verify } = crypto.subtle;
			t.after(() => (crypto.subtle.verify = verify));
			let reached = false;
			crypto.subtle.verify = async (/** @type {any[]} */ ...args) => {
				if (!reached && args[0]?.name === 'ECDSA') {
					reached = true;
					await s.provider.approve(mine.first.pairingId, { code: mine.sas });
				}
				return /** @type {any} */ (verify).apply(crypto.subtle, args);
			};
			refused(await ask(slow.reveal, otherNode), 'PAIRING_UNKNOWN');
			assert.ok(reached);
			assert.equal(s.pending.length, 1);
			assert.deepEqual(s.ended, [], 'the human never saw it');
		});
	}

	test('an approval that is refused ends nothing, and one taken back brings nothing back', async (t) => {
		const s = await serve(t, { signIn: true });
		const { pair, invitationId } = await s.invited();
		await ask(pair);
		await s.provider.approve(invitationId, { code: s.pending[0].sas });
		const grant = held(await ask(pair));
		s.provider.openPairingWindow();
		const naming = await s.inBand();
		const request = {
			...naming.reveal,
			replaceGrantId: grant.grantId,
			replaceProof: await replaceProof(grant.secret, naming.transcript)
		};
		assert.equal((await ask(request)).status, 'PENDING');
		const other = await s.inBand({ from: otherNode });
		await ask(other.reveal, otherNode);
		await s.provider.revoke(grant.grantId);
		await assert.rejects(s.provider.approve(naming.first.pairingId, { code: naming.sas }), {
			code: 'REPLACE_REFUSED'
		});
		assert.equal((await ask(other.reveal, otherNode)).status, 'PENDING');
		assert.equal((await s.inBand({ from: thirdNode })).first.status, 'PENDING', 'still open');

		s.provider.openPairingWindow();
		const mine = await s.inBand();
		await ask(mine.reveal);
		await s.provider.approve(mine.first.pairingId, { code: mine.sas });
		assert.equal(await s.provider.deny(mine.first.pairingId), true);
		refused(await ask(other.reveal, otherNode), 'PAIRING_UNKNOWN');
		refused((await s.inBand({ from: thirdNode })).first, 'PAIRING_DISABLED');
	});
});

describe('with an invitation: what is granted is what the human was shown', () => {
	for (const [name, signIn] of KINDS) {
		test(`${name}: only the request that waits is a repeat`, async (t) => {
			const s = await serve(t, { signIn });
			const { pair, request, record, invitationId } = await s.invited();
			const thief = await passkey();
			assert.equal((await ask(pair)).status, 'PENDING');
			const waits = await record();
			for (const changed of [
				await request({ key: thief }),
				await request({ label: 'Another app' }),
				await request(), // a new proof of the same DID
				{ ...pair, scopes: [CREATE, READ] },
				{ ...pair, proof: randomBytes(32) },
				{ ...pair, replaceGrantId: 'made-up' }
			]) {
				refused(await ask(changed), 'INVITATION_USED');
			}
			refused(await ask(pair, otherNode), 'INVITATION_USED');
			assert.deepEqual(await record(), waits, 'nothing changed, and none is counted as failed');
			assert.equal(s.pending.length, 1);
			assert.equal((await ask(later(pair))).status, 'PENDING');
			await s.provider.approve(invitationId, { code: s.pending[0].sas });
			refused(await ask(await request({ key: thief })), 'INVITATION_USED');
			assert.equal((await ask(later(pair))).status, 'GRANTED');
			const [grant] = await s.provider.grants();
			assert.equal(grant.did, key.did);
		});

		test(`${name}: a pairing waits until the end of the invitation at the latest`, async (t) => {
			const s = await serve(t, { signIn });
			const { pair, invitationId } = await s.invited();
			await ask(pair);
			s.clock.ahead = 601_000;
			refused(await ask(pair), 'INVITATION_EXPIRED');
			await s.provider.approve(invitationId, { code: s.pending[0].sas }).catch(() => {});
			assert.notEqual((await ask(pair)).status, 'GRANTED');
			assert.deepEqual(await s.provider.grants(), []);
		});

		test(`${name}: an invitation of another extension is unknown, also in one store`, async (t) => {
			const one = memoryStore();
			const store = /** @type {any} */ ({ grants: one, invitations: one });
			const s = await serve(t, { signIn, store });
			const cards = createProvider({
				libp2p: providerNode,
				manifest: {
					id: 'cards',
					name: 'Kontakte (Test)',
					version: '0.1.0',
					scopes: [{ name: 'cards:card:read', description: 'Eine Karte lesen' }]
				},
				commands: {},
				signIn,
				store
			});
			await cards.start();
			t.after(() => cards.stop());
			const { invitationId } = await cards.createInvitation({ scopes: ['cards:card:read'] });
			const { pair } = await s.invited();
			refused(await ask({ ...pair, invitationId, scopes: [] }), 'INVITATION_UNKNOWN');
			refused(await ask({ ...pair, extensionId: 'cards' }), 'INVITATION_UNKNOWN');
			assert.equal((await ask(pair)).status, 'PENDING');
			// An invitation is no grant, and a start ends none of its own or of the other extension.
			assert.deepEqual(await s.provider.grants(), []);
			await s.provider.stop();
			await s.provider.start();
			assert.equal((await one.get(invitationId))?.state, 'open');
			assert.equal((await ask(pair)).status, 'PENDING');
		});
	}

	test('at a provider that offers sign-in: an approval in time is answered past the end', async (t) => {
		const s = await serve(t, { signIn: true });
		const { pair, invitationId, record } = await s.invited();
		s.clock.ahead = 595_000;
		await ask(pair);
		await s.provider.approve(invitationId, { code: s.pending[0].sas });
		assert.deepEqual(await s.provider.grants(), [], 'nobody fetched it yet');
		assert.equal((await record()).secretHex, '', 'the invitation is used from the approval on');
		s.clock.ahead = 710_000;
		const granted = await ask(pair);
		assert.equal(granted.status, 'GRANTED');
		s.clock.ahead = 825_000;
		assert.deepEqual(await ask(later(pair)), granted);
		s.clock.ahead = 831_000;
		refused(await ask(pair), 'INVITATION_USED');
	});

	test('… nobody came for it: nothing was granted, and the invitation is used', async (t) => {
		const s = await serve(t, { signIn: true });
		const { pair, invitationId, request, record } = await s.invited();
		await ask(pair);
		await s.provider.approve(invitationId, { code: s.pending[0].sas });
		s.clock.ahead = 115_000;
		await s.provider.approve(invitationId, { code: s.pending[0].sas });
		refused(await ask(await request({ label: 'Another' })), 'INVITATION_USED');
		s.clock.ahead = 121_000;
		refused(await ask(pair), 'INVITATION_USED');
		assert.equal((await record()).state, 'used');
		await assert.rejects(s.provider.approve(invitationId, { code: s.pending[0].sas }));
		assert.deepEqual(await s.provider.grants(), []);
	});

	test('… and a refusal is repeated for two minutes, past the end too', async (t) => {
		const s = await serve(t, { signIn: true });
		const { pair, invitationId, record, request } = await s.invited();
		s.clock.ahead = 595_000;
		await ask(pair);
		await s.provider.deny(invitationId);
		assert.equal((await record()).secretHex, '');
		for (const ahead of [595_000, 650_000, 710_000]) {
			s.clock.ahead = ahead;
			refused(await ask(later(pair)), 'PAIRING_DENIED');
			refused(await ask(await request({ label: 'Another' })), 'INVITATION_USED');
			refused(await ask(pair, otherNode), 'INVITATION_USED');
		}
		s.clock.ahead = 716_000;
		refused(await ask(pair), 'INVITATION_USED');
	});

	test('… also when the provider was started again meanwhile', async (t) => {
		const store = { grants: memoryStore(), invitations: memoryStore() };
		for (const decision of ['approve', 'deny']) {
			const clock = { ahead: 0 };
			const first = await serve(t, { signIn: true, store, clock });
			const { pair, invitationId } = await first.invited();
			await ask(pair);
			await first.provider.stop();
			const second = await serve(t, { signIn: true, store, clock });
			if (decision === 'approve') {
				await second.provider.approve(invitationId, { code: first.pending[0].sas });
			} else await second.provider.deny(invitationId);
			clock.ahead = 100_000;
			const answer = await ask(pair);
			if (decision === 'approve') assert.equal(answer.status, 'GRANTED');
			else refused(answer, 'PAIRING_DENIED');
			clock.ahead = 221_000;
			refused(await ask(pair), 'INVITATION_USED');
			await second.provider.stop();
		}
	});

	test('at a provider that does not: a refusal once, and nothing past the end, as in revision 2', async (t) => {
		const s = await serve(t, { signIn: false });
		const declined = await s.invited();
		await ask(declined.pair);
		await s.provider.deny(declined.invitationId);
		refused(await ask(declined.pair), 'PAIRING_DENIED');
		refused(await ask(declined.pair), 'INVITATION_USED');
		for (const decision of ['approve', 'deny']) {
			s.clock.ahead = 0;
			const { pair, invitationId } = await s.invited();
			await ask(pair);
			await s.provider[/** @type {'approve' | 'deny'} */ (decision)](invitationId, {
				code: s.pending.at(-1).sas
			});
			s.clock.ahead = 601_000;
			refused(await ask(pair), 'INVITATION_USED');
		}
		assert.deepEqual(await s.provider.grants(), []);
	});
});

describe('the DID proof of a pairing', () => {
	/** @type {[string, number, string, string][]} name, flags, with sign-in, without */
	const cases = [
		['the UP flag alone', UP, 'DID_REQUIRED', 'PENDING'],
		['no flag', 0, 'DID_REQUIRED', 'DID_SIGNATURE_INVALID'],
		['the UV flag alone', UV, 'DID_SIGNATURE_INVALID', 'DID_SIGNATURE_INVALID'],
		['both flags', UP | UV, 'PENDING', 'PENDING']
	];
	for (const [name, signIn] of KINDS) {
		test(`${name}: which flags a passkey has to set, in both modes`, async (t) => {
			const s = await serve(t, { signIn });
			s.provider.openPairingWindow();
			for (const [flags, set, mode, without] of cases) {
				const expected = signIn ? mode : without;
				const by = { did: key.did, assert: (/** @type {Uint8Array} */ h) => key.assert(h, set) };
				const { pair, record } = await s.invited({ key: by });
				const inBand = await s.inBand({ key: by });
				for (const answer of [await ask(pair), await ask(inBand.reveal)]) {
					if (expected === 'PENDING') assert.equal(answer.status, 'PENDING', flags);
					else refused(answer, expected);
					if (expected === 'DID_REQUIRED') assert.match(answer.error, /verifies its user/);
				}
				assert.equal((await record()).failures, expected === 'PENDING' ? 0 : 1);
				if (expected === 'PENDING') await s.provider.deny(inBand.first.pairingId);
				if (expected === 'PENDING') await ask(inBand.reveal);
			}
		});
	}
});

describe('a provider that begins or stops to offer sign-in', () => {
	for (const [name, from, to] of /** @type {[string, boolean, boolean][]} */ ([
		['begins', false, true],
		['stops', true, false]
	])) {
		test(`${name}: open invitations and the pairings that wait end`, async (t) => {
			const store = { grants: memoryStore(), invitations: memoryStore() };
			const before = await serve(t, { signIn: from, store });
			const open = await before.invited();
			const waits = await before.invited();
			await ask(waits.pair);
			const approved = await before.invited();
			await ask(approved.pair);
			before.provider.openPairingWindow();
			const inBand = await before.inBand();
			await ask(inBand.reveal);
			const { sas } = before.pending.find((p) => p.id === approved.invitationId);
			// Approved, and not fetched yet: it ends with the others.
			await before.provider.approve(approved.invitationId, { code: sas });
			await before.provider.stop();
			assert.equal((await open.record()).state, 'open', 'a restart alone ends no invitation');

			const now = await serve(t, { signIn: to, store });
			for (const { pair, record } of [open, waits, approved]) {
				refused(await ask(pair), 'INVITATION_USED');
				assert.equal((await record()).state, 'used');
				assert.equal((await record()).secretHex, '');
			}
			assert.deepEqual(await now.provider.approvals(), []);
			assert.deepEqual(
				now.came.map(({ id, reason }) => [id, reason]),
				[[approved.invitationId, 'not-fetched']]
			);
			refused(await ask(inBand.reveal), 'PAIRING_UNKNOWN');
			await assert.rejects(now.provider.approve(inBand.first.pairingId, { code: inBand.sas }));
			assert.deepEqual(await now.provider.grants(), []);
			const fresh = await now.invited();
			assert.equal((await ask(fresh.pair)).status, 'PENDING');
		});
	}

	test('an invitation of the published 0.2.0-draft.9 ends when sign-in begins, and holds without it', async (t) => {
		for (const [name, signIn] of KINDS) {
			const store = { grants: memoryStore(), invitations: memoryStore() };
			const older = draft9.createProvider({
				libp2p: providerNode,
				manifest: MANIFEST,
				commands: {},
				store: /** @type {any} */ (store)
			});
			const { uri } = await older.createInvitation({ scopes: [READ] });
			const s = await serve(t, { signIn, store });
			const { pair } = await invitationRequest(providerNode, uri, { consumerPeerId: me(), key });
			const answer = await ask(pair);
			if (signIn) refused(answer, 'INVITATION_USED');
			else assert.equal(answer.status, 'PENDING', name);
			await s.provider.stop();
		}
	});

	test('a stop ends the pairing that waits in-band and the window, also when it starts again', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const { reveal, first, sas } = await s.inBand();
		await ask(reveal);
		await s.provider.stop();
		await assert.rejects(s.provider.approve(first.pairingId, { code: sas }));
		await s.provider.start();
		refused(await ask(reveal), 'PAIRING_UNKNOWN');
		refused((await s.inBand()).first, 'PAIRING_DISABLED');
	});
});

describe('an older consumer (0.2.0-draft.9) at a provider that does not offer sign-in', () => {
	test('pairs in both modes when a human confirms: it repeats the same request', async (t) => {
		const s = await serve(t, { signIn: false });
		const consumer = draft9.createConsumer({
			libp2p: consumerNode,
			label: 'An older app',
			did: key.did,
			signDid: (hash) => key.assert(hash, UP)
		});
		await consumer.start();
		t.after(() => consumer.stop());
		await consumer.addProvider(providerNode.getMultiaddrs()[0].toString());
		/** Approve after the app has asked a second time. @param {(onCode: any) => Promise<any>} pair */
		async function paired(pair) {
			const waiting = s.pending.length;
			let code = '';
			const granted = pair((/** @type {string} */ sas) => (code = sas));
			await until(() => s.pending.length > waiting && code !== '');
			await new Promise((r) => setTimeout(r, 1200));
			const shown = s.pending[waiting];
			assert.equal(shown.sas, code);
			await s.provider.approve(shown.id, { code });
			assert.deepEqual((await granted).scopes, [READ]);
			assert.equal(s.pending.length, waiting + 1);
		}
		const { uri } = await s.provider.createInvitation({ scopes: [READ] });
		await paired((onCode) => consumer.pairWithInvitation(uri, { onCode }));
		s.provider.openPairingWindow();
		await paired((onCode) =>
			consumer.pairInBand(providerNode.peerId.toString(), 'invoice', { scopes: [READ], onCode })
		);
		assert.deepEqual(await consumer.call(providerNode.peerId.toString(), 'invoice', 'status'), {
			state: 'created'
		});
		// Its grant has no secret, and a sign-in is refused here whatever is asked.
		const connection = await consumerNode.dial(providerNode.getMultiaddrs()[0], { force: true });
		const [grant] = await s.provider.grants();
		const { answer } = await askSignIn(
			connection,
			{ grantId: grant.grantId, secret: randomBytes(32) },
			{ consumerPeerId: me() }
		);
		assert.equal(answer.errorCode, 'SIGN_IN_FAILED');
	});
});
