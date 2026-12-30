// SPDX-License-Identifier: MIT
// The rules of a pairing on the provider's side (ucep-auth.md §5.1, §5.2,
// §6.1, §9), met by a client that sends each message by hand. Most hold at
// every provider, some only at one that offers sign-in: each test says at
// which. All data made up.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import * as draft9 from 'ucep-draft9';

import { UcepError, createProvider, memoryStore, replaceProof } from '../src/index.js';
import { concat, randomBytes, sha256, utf8 } from '../src/crypto.js';
import {
	CREATE,
	MANIFEST,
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

const me = (from = consumerNode) => from.peerId.toString();

/** One PairRequest, on a connection of its own. @param {any} pair @param {any} [from] */
async function ask(pair, from = consumerNode) {
	const connection = await from.dial(providerNode.getMultiaddrs()[0], { force: true });
	try {
		return (await send(connection, { pair })).pair;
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
	return { provider, store, clock, pending, inBand, invited };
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
			refused((await s.inBand()).first, 'RATE_LIMITED');
			refused((await s.inBand({ from: otherNode })).first, 'RATE_LIMITED');
			// Time does not bring them back, a new window does.
			s.clock.ahead = 60_000;
			refused((await s.inBand()).first, 'RATE_LIMITED');
			s.provider.openPairingWindow();
			assert.equal((await s.inBand()).first.status, 'PENDING');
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
	test('at a provider that offers sign-in: a grant for two minutes from the approval', async (t) => {
		const s = await serve(t, { signIn: true });
		s.provider.openPairingWindow();
		const { reveal, first, sas } = await s.inBand();
		await ask(reveal);
		s.clock.ahead = 110_000;
		await s.provider.approve(first.pairingId, { code: sas });
		// The two minutes of the pending pairing end in between.
		s.clock.ahead = 225_000;
		assert.equal((await ask(reveal)).status, 'GRANTED');
		s.clock.ahead = 232_000;
		refused(await ask(reveal), 'PAIRING_UNKNOWN');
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
		const { pair, invitationId } = await s.invited();
		s.clock.ahead = 595_000;
		await ask(pair);
		await s.provider.approve(invitationId, { code: s.pending[0].sas });
		s.clock.ahead = 710_000;
		assert.equal((await ask(pair)).status, 'GRANTED');
		s.clock.ahead = 716_000;
		refused(await ask(pair), 'INVITATION_USED');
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
			clock.ahead = 121_000;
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
			if (!from) await before.provider.approve(approved.invitationId, { code: sas });
			await before.provider.stop();
			assert.equal((await open.record()).state, 'open', 'a restart alone ends no invitation');

			const now = await serve(t, { signIn: to, store });
			for (const { pair, record } of [open, waits, approved]) {
				refused(await ask(pair), 'INVITATION_USED');
				assert.equal((await record()).state, 'used');
				assert.equal((await record()).secretHex, '');
			}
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
