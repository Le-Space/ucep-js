// SPDX-License-Identifier: MIT
// Conformance with the spec's test vectors (ucep-spec/test-vectors/pairing-v1.json and, for wire
// revision 3, sign-in-v1.json).
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { peerIdFromString } from '@libp2p/peer-id';

import { fromHex, sha256, toHex, utf8 } from '../src/crypto.js';
import { checkStatement, parseDidKey, refusesDid, verifyDidProof } from '../src/did.js';
import { encodeInvitation, parseInvitation, parseProviderInput, wrapInLink } from '../src/links.js';
import { opensSession, provePending, provesAsk, provesReplaced, replaces } from '../src/sign-in.js';
import {
	inBandCommitment,
	inBandTranscript,
	invitationTranscript,
	pairingProof,
	parseStatement,
	replaceProof,
	replacedProof,
	shortAuthString,
	signInAsk,
	signInProofA,
	signInProofC,
	signInProofP,
	signInTranscript,
	statementText,
	transcriptHash
} from '../src/transcript.js';

const V = JSON.parse(readFileSync(new URL('./fixtures/pairing-v1.json', import.meta.url), 'utf8'));
const S = JSON.parse(readFileSync(new URL('./fixtures/sign-in-v1.json', import.meta.url), 'utf8'));
const inv = V.invitation;

describe('invitation URI', () => {
	test('encodes exactly as the vector, and parses back', () => {
		const invitation = {
			providerPeerId: inv.providerPeerId,
			extensionId: inv.extensionId,
			invitationId: inv.invitationId,
			secret: fromHex(inv.secretHex),
			expiresAt: inv.expiresAt,
			scopes: inv.scopes,
			addrs: inv.addrs
		};
		assert.equal(encodeInvitation(invitation), inv.invitation);
		assert.deepEqual(parseInvitation(inv.invitation), invitation);
		assert.deepEqual(parseInvitation(inv.link), invitation);
		assert.equal(wrapInLink('https://app.example.com/', inv.invitation), inv.link);
	});

	test('refuses what is malformed, and an invitation in a query', () => {
		assert.throws(() => parseInvitation(inv.invitation.replace('v=1', 'v=2')), /version/);
		assert.throws(() => parseInvitation(inv.invitation.replace(/s=[^&]+/, 's=AAAA')), /32 bytes/);
		assert.throws(
			() => parseInvitation(inv.invitation.replace('invoice%3Aeigenbeleg', 'other%3Aeigenbeleg')),
			/scope/
		);
		assert.throws(() =>
			parseInvitation(`https://app.example.com/?ucep=${encodeURIComponent(inv.invitation)}`)
		);
	});
});

describe('provider input', () => {
	test('a PeerId, a multiaddr, a provider link; not an invitation', () => {
		assert.deepEqual(parseProviderInput(inv.providerPeerId), {
			peerId: inv.providerPeerId,
			addrs: [],
			extensionIds: []
		});
		assert.equal(parseProviderInput(inv.addrs[0]).peerId, inv.providerPeerId);
		const link = `web+ucep:peer?v=1&peer=${inv.providerPeerId}&addr=${encodeURIComponent(inv.addrs[1])}&ext=invoice`;
		assert.deepEqual(parseProviderInput(link), {
			peerId: inv.providerPeerId,
			addrs: [inv.addrs[1]],
			extensionIds: ['invoice']
		});
		assert.throws(() => parseProviderInput(inv.invitation), /invitation/);
		assert.throws(() => parseProviderInput('12D3KooWnotapeerid'));
	});
});

describe('invitation-mode vectors', () => {
	for (const v of V.vectors) {
		test(v.name, async () => {
			const t = invitationTranscript({
				extensionId: inv.extensionId,
				invitationId: inv.invitationId,
				providerPeerId: inv.providerPeerId,
				consumerPeerId: v.connectionConsumerPeerId,
				scopes: v.requestedScopes,
				did: v.did ?? undefined
			});
			const hash = await transcriptHash(t);
			if (v.expected !== 'PAIRING_PROOF_INVALID') {
				assert.equal(toHex(t), v.transcriptHex);
				assert.equal(toHex(hash), v.transcriptHashHex);
				assert.equal(shortAuthString(hash), v.sas);
			}
			const proof = await pairingProof(fromHex(inv.secretHex), t);
			assert.equal(toHex(proof) === v.proofHex, v.expected !== 'PAIRING_PROOF_INVALID');
			if (v.didSignatureHex && v.expected !== 'PAIRING_PROOF_INVALID') {
				assert.equal(
					await verifyDidProof(
						v.did,
						{ format: 'RAW', signature: fromHex(v.didSignatureHex) },
						hash
					),
					true
				);
			}
		});
	}
});

describe('in-band vectors', () => {
	for (const v of V.inBandVectors) {
		test(v.name, async () => {
			const revealed = fromHex(v.revealedNonceHex);
			// The commitment at a provider that does not offer sign-in, whatever DID follows.
			const commitment = await inBandCommitment({ nonceC: revealed, did: v.did, signIn: false });
			assert.deepEqual(commitment, await sha256(revealed));
			const matches = toHex(commitment) === v.commitmentHex;
			assert.equal(matches, v.expected !== 'COMMITMENT_MISMATCH');
			if (!matches) return;
			const hash = await transcriptHash(
				inBandTranscript({
					extensionId: inv.extensionId,
					pairingId: v.pairingId,
					providerPeerId: inv.providerPeerId,
					consumerPeerId: v.connectionConsumerPeerId,
					scopes: v.requestedScopes,
					did: v.did ?? undefined,
					nonceC: revealed,
					nonceP: fromHex(v.noncePHex)
				})
			);
			assert.equal(toHex(hash), v.transcriptHashHex);
			assert.equal(shortAuthString(hash), v.sas);
			if (v.didSignatureHex) {
				assert.equal(
					await verifyDidProof(
						v.did,
						{ format: 'RAW', signature: fromHex(v.didSignatureHex) },
						hash
					),
					true
				);
				// a signature over another transcript does not verify
				assert.equal(
					await verifyDidProof(
						v.did,
						{ format: 'RAW', signature: fromHex(v.didSignatureHex) },
						new Uint8Array(32)
					),
					false
				);
			}
		});
	}
});

// ---------------------------------------------------------------- signing in (sign-in-v1.json)

const subtle = globalThis.crypto.subtle;
const grantSecret = fromHex(S.grant.grantSecretHex);
const otherSecret = fromHex(S.otherSecretHex);
/** A key of the provider's own, for a grant it does not hold. */
const ownKey = fromHex('00'.repeat(31) + '01');

/** @param {any} proof a proof as the vector file writes it */
const proofOf = (proof) => ({
	format: proof.format,
	signature: fromHex(proof.signatureHex),
	...(proof.format === 'WEBAUTHN'
		? {
				authenticatorData: fromHex(proof.authenticatorDataHex),
				clientDataJSON: fromHex(proof.clientDataJSONHex)
			}
		: {})
});

/** Sign with the Ed25519 key of a 32-byte seed. @param {string} seedHex @param {Uint8Array} data */
async function ed25519Sign(seedHex, data) {
	const pkcs8 = fromHex(`302e020100300506032b657004220420${seedHex}`);
	const key = await subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
	return new Uint8Array(await subtle.sign('Ed25519', key, data));
}

/** The grant a provider holds under `grantId`, or null: a replaced one opens nothing. @param {any[]} held @param {string} grantId */
function heldGrant(held, grantId) {
	const g = held.find((x) => x.grantId === grantId);
	if (!g || g.replaced) return null;
	return { secret: fromHex(g.grantSecretHex), did: g.did, expired: g.expired };
}

describe('sign-in vectors: keys and the grant', () => {
	test('the file is the one the specification was written with', () => {
		assert.equal(S.version, 'ucep-sign-in-v1');
		assert.equal(S.statements.length, 33);
		assert.equal(S.signIns.length, 17);
		assert.equal(S.replacements.length, 12);
		assert.equal(S.didProofs.length, 14);
		assert.equal(S.commitments.length, 6);
		for (const name of ['provider', 'consumer', 'consumerDid']) {
			assert.deepEqual(S.keys[name], V.keys[name], `${name} is the key of pairing-v1.json`);
		}
	});

	test('PeerIds and DIDs follow from the public keys', () => {
		for (const name of ['provider', 'consumer', 'otherConsumer', 'otherProvider']) {
			const k = S.keys[name];
			const id = peerIdFromString(k.peerId);
			assert.equal(toHex(id.toMultihash().bytes), k.peerIdMultihashHex, name);
			assert.ok(k.peerIdMultihashHex.endsWith(k.publicKeyHex), name);
		}
		for (const name of ['consumerDid', 'otherDid']) {
			const key = parseDidKey(S.keys[name].did);
			assert.equal(key.type, 'Ed25519');
			assert.equal(toHex(key.publicKey), S.keys[name].publicKeyHex, name);
		}
		for (const name of ['passkey', 'otherPasskey']) {
			const key = parseDidKey(S.keys[name].did);
			assert.equal(key.type, 'P-256');
			assert.equal(toHex(key.publicKey), S.keys[name].publicKeyUncompressedHex, name);
		}
		assert.equal(S.grant.did, S.keys.consumerDid.did);
		assert.equal(S.grant.extensionId, inv.extensionId);
	});
});

describe('sign-in vectors: statements', () => {
	for (const v of S.statements) {
		test(`${v.name}: ${v.expected}${v.rule ? ` (${v.rule})` : ''}`, async () => {
			const statement = fromHex(v.statementHex);
			assert.equal(toHex(utf8(v.statement)), v.statementHex);
			assert.equal(toHex(await sha256(statement)), v.statementHashHex);
			// As the provider: at this extension, on this connection, at this time.
			const outcome = await checkStatement({
				statement,
				proof: proofOf(v.proof),
				peerId: v.connectionConsumerPeerId,
				now: v.now,
				allowRaw: v.rawStatementAllowed
			});
			assert.equal(outcome.ok ? 'ACCEPTED' : 'STATEMENT_REFUSED', v.expected);
			assert.equal(outcome.ok ? undefined : outcome.rule, v.rule);
			if (!outcome.ok) return;
			// As the consumer: the same bytes from the lines, and for RAW the same signature.
			const lines = parseStatement(statement);
			assert.ok(lines);
			assert.equal(toHex(statementText(lines)), v.statementHex);
			if (v.proof.format === 'RAW') {
				const signer = [S.keys.consumerDid, S.keys.otherDid].find((k) => k.did === lines.did);
				const signature = await ed25519Sign(signer.seedHex, await sha256(statement));
				assert.equal(toHex(signature), v.proof.signatureHex, 'Ed25519 is deterministic');
			}
		});
	}

	test('verifyDidProof asks for the UP flag only, and its proof is no statement', async () => {
		// What a UP-only check says of each WEBAUTHN proof in the file: it takes the assertion
		// without the UV flag, which a statement must not.
		const upOnly = S.statements.find((s) => s.name === 'passkey-user-present-only');
		const hash = fromHex(upOnly.statementHashHex);
		const did = parseStatement(fromHex(upOnly.statementHex))?.did ?? '';
		assert.equal(await verifyDidProof(did, proofOf(upOnly.proof), hash), true);
		const asStatement = await checkStatement({
			statement: fromHex(upOnly.statementHex),
			proof: proofOf(upOnly.proof),
			peerId: upOnly.connectionConsumerPeerId,
			now: upOnly.now
		});
		assert.deepEqual(asStatement, { ok: false, rule: 'user-verification' });
		for (const v of S.statements.filter((s) => s.proof.format === 'WEBAUTHN')) {
			const flags = fromHex(v.proof.authenticatorDataHex)[32];
			const wanted = v.expected === 'ACCEPTED' || (v.rule === 'user-verification' && flags & 1);
			const d = parseStatement(fromHex(v.statementHex))?.did ?? '';
			assert.equal(
				await verifyDidProof(d, proofOf(v.proof), fromHex(v.statementHashHex)),
				Boolean(wanted),
				v.name
			);
		}
	});

	test('a RAW statement is refused unless the extension allows it: the default', async () => {
		const valid = S.statements.find((s) => s.name === 'valid');
		const outcome = await checkStatement({
			statement: fromHex(valid.statementHex),
			proof: proofOf(valid.proof),
			peerId: valid.connectionConsumerPeerId,
			now: valid.now
		});
		assert.deepEqual(outcome, { ok: false, rule: 'proof-format' });
	});
});

describe('sign-in vectors: sign-ins', () => {
	for (const v of S.signIns) {
		test(`${v.name}: ${v.expected ?? v.expectedConsumer ?? v.expectedFirst}`, async () => {
			const nonceC = fromHex(v.first.nonceCHex);
			const proofA = fromHex(v.first.proofAHex);
			const anotherPeerAnswers = Boolean(v.answer?.madeWithSecretHex);

			// As the consumer: ask, with the PeerIds as it sees its connection, and proofA.
			const [, , , askProvider, askConsumer] = v.first.ask.split('\n');
			const ask = signInAsk({
				extensionId: S.grant.extensionId,
				grantId: v.first.grantId,
				providerPeerId: askProvider,
				consumerPeerId: askConsumer,
				nonceC
			});
			assert.equal(toHex(ask), v.first.askHex);
			const ownProofA = toHex(await signInProofA(grantSecret, ask));
			if (v.name === 'wrong-proof-a') {
				assert.notEqual(ownProofA, v.first.proofAHex, 'made with another secret on purpose');
				assert.equal(toHex(await signInProofA(otherSecret, ask)), v.first.proofAHex);
			} else {
				assert.equal(ownProofA, v.first.proofAHex);
			}

			// As the provider: both PeerIds from the connection, never from the message.
			const grant = heldGrant(v.providerHolds, v.first.grantId);
			const proved = await provesAsk({
				grant,
				ownKey,
				extensionId: S.grant.extensionId,
				grantId: v.first.grantId,
				providerPeerId: v.connectionProviderPeerId,
				consumerPeerId: v.connectionConsumerPeerId,
				nonceC,
				proofA
			});
			if (anotherPeerAnswers) {
				assert.equal(proved, false, 'a provider that does not hold the grant would refuse');
			} else {
				assert.equal(proved ? 'PENDING' : 'SIGN_IN_FAILED', v.expectedFirst);
			}
			if (v.expectedFirst !== 'PENDING') {
				assert.equal(v.answer, undefined);
				return;
			}

			const nonceP = fromHex(v.answer.noncePHex);
			const lines = {
				extensionId: S.grant.extensionId,
				grantId: v.first.grantId,
				signInId: v.answer.signInId,
				nonceC,
				nonceP
			};
			// As the consumer: the transcript with the PeerIds of its connection, then proofP.
			const consumerTranscript = signInTranscript({
				...lines,
				providerPeerId: askProvider,
				consumerPeerId: askConsumer
			});
			assert.equal(toHex(consumerTranscript), v.answer.transcriptHex);
			const proofP = fromHex(v.answer.proofPHex);
			const continues =
				toHex(await signInProofP(grantSecret, consumerTranscript)) === v.answer.proofPHex;
			assert.equal(continues ? 'CONTINUES' : 'STOPS', v.expectedConsumer);

			if (anotherPeerAnswers) {
				const made = await signInProofP(fromHex(v.answer.madeWithSecretHex), consumerTranscript);
				assert.deepEqual(made, proofP);
				assert.equal(v.second, undefined, 'the consumer sends nothing more');
				return;
			}
			// As the provider: the answer it gives, with this signInId and nonceP.
			const pending = await provePending({
				secret: /** @type {NonNullable<typeof grant>} */ (grant).secret,
				...lines,
				providerPeerId: v.connectionProviderPeerId,
				consumerPeerId: v.connectionConsumerPeerId
			});
			assert.equal(toHex(pending.transcript), v.answer.transcriptHex);
			assert.equal(toHex(pending.proofP), v.answer.proofPHex);

			// As the consumer: proofC over the statement it sends.
			const statement = fromHex(v.second.statementHex);
			assert.equal(toHex(await sha256(statement)), v.second.statementHashHex);
			const ownProofC = toHex(await signInProofC(grantSecret, consumerTranscript, statement));
			if (['wrong-proof-c', 'proof-c-over-another-statement'].includes(v.name)) {
				assert.notEqual(ownProofC, v.second.proofCHex, 'wrong on purpose');
			} else {
				assert.equal(ownProofC, v.second.proofCHex);
			}

			// As the provider: the second answer, at this time.
			const outcome = await opensSession({
				grant: /** @type {NonNullable<typeof grant>} */ (grant),
				transcript: pending.transcript,
				proofC: fromHex(v.second.proofCHex),
				did: v.second.did,
				statement,
				statementProof: proofOf(v.second.statementProof),
				consumerPeerId: v.connectionConsumerPeerId,
				now: v.now,
				allowRaw: v.rawStatementAllowed
			});
			assert.equal(outcome.code, v.expected);
			if (v.expected === 'STATEMENT_REFUSED') assert.equal(v.providerTime, v.now);
			if (outcome.code === 'GRANTED') {
				assert.equal(outcome.expiresAt, parseStatement(statement)?.expiresAt);
			}
		});
	}
});

describe('sign-in vectors: replacements', () => {
	const pairingTranscript = {
		invitation: V.vectors.find((/** @type {any} */ x) => x.name === 'granted-with-did').transcript,
		'in-band': V.inBandVectors.find((/** @type {any} */ x) => x.name === 'in-band-sas-with-did')
			.transcript
	};
	for (const v of S.replacements) {
		test(`${v.name}: ${v.expected ?? v.expectedConsumer}`, async () => {
			// The transcript is the one of the pairing the proofs are sent in.
			const base = pairingTranscript[/** @type {'invitation' | 'in-band'} */ (v.mode)];
			const expectedTranscript = base
				.split('\n')
				.map((/** @type {string} */ line, /** @type {number} */ i) =>
					i === 6 ? v.pairingDid : line
				)
				.join('\n');
			assert.equal(v.transcript, expectedTranscript);
			const transcript = fromHex(v.transcriptHex);
			assert.deepEqual(transcript, utf8(v.transcript));

			// As the consumer: replaceProof with the secret of the grant it names.
			const named = v.providerHolds.find((/** @type {any} */ g) => g.grantId === v.replaceGrantId);
			const namedSecret = named ? fromHex(named.grantSecretHex) : grantSecret;
			const ownReplaceProof = toHex(await replaceProof(namedSecret, transcript));
			const wrongOnPurpose = [
				'wrong-replace-proof',
				'replace-proof-from-another-pairing',
				'another-grant-of-the-same-did'
			].includes(v.name);
			assert.equal(ownReplaceProof === v.replaceProofHex, !wrongOnPurpose);

			// As the provider: the three conditions, and the proof back.
			if (v.expected) {
				const grant = heldGrant(v.providerHolds, v.replaceGrantId);
				const ok = await replaces({
					grant,
					ownKey,
					transcript,
					proof: fromHex(v.replaceProofHex),
					did: v.pairingDid
				});
				assert.equal(ok ? 'REPLACED' : 'REPLACE_REFUSED', v.expected);
				if (ok) {
					const back = await replacedProof(
						/** @type {NonNullable<typeof grant>} */ (grant).secret,
						transcript,
						v.newGrantId
					);
					assert.equal(toHex(back), v.replacedProofHex);
				} else {
					assert.equal(v.newGrantId, undefined);
				}
			}

			// As the consumer: drop the old record only with a replacedProof that verifies.
			if (v.expectedConsumer) {
				const drops = await provesReplaced({
					oldSecret: grantSecret,
					transcript,
					newGrantId: v.newGrantId,
					proof: v.replacedProofHex ? fromHex(v.replacedProofHex) : undefined
				});
				assert.equal(drops ? 'DROPS_OLD' : 'KEEPS_BOTH', v.expectedConsumer);
			}
		});
	}

	test('the five messages keyed with one grant secret never collide', () => {
		const words = ['ask\n', 'provider\n', 'consumer\n', 'replace\n', 'replaced\n'];
		for (const a of words)
			for (const b of words) if (a !== b) assert.ok(!a.startsWith(b) && !b.startsWith(a));
	});
});

describe('sign-in vectors: the DID proof of a pairing', () => {
	for (const v of S.didProofs) {
		test(`${v.name}: ${v.expected}`, async () => {
			const hash = await transcriptHash(utf8(v.transcript));
			assert.equal(toHex(hash), v.transcriptHashHex);
			const refused = await refusesDid({
				did: v.did ?? undefined,
				proof: v.didProof ? proofOf(v.didProof) : undefined,
				transcriptHash: hash,
				signIn: v.providerOffersSignIn,
				allowRaw: v.rawStatementAllowed
			});
			assert.equal(refused ?? 'PASSES', v.expected);
		});
	}

	test('an authenticatorData too short to hold flags is a proof that does not verify', async () => {
		const v = S.didProofs.find((x) => x.name === 'user-verified');
		const proof = proofOf(v.didProof);
		for (const authenticatorData of [proof.authenticatorData?.slice(0, 36), undefined]) {
			const refused = await refusesDid({
				did: v.did,
				proof: { ...proof, authenticatorData },
				transcriptHash: fromHex(v.transcriptHashHex),
				signIn: true
			});
			assert.equal(refused, 'DID_SIGNATURE_INVALID');
		}
	});

	test('a DID an extension requires is required without sign-in too, a DID nobody requires is not', async () => {
		const base = { did: undefined, proof: undefined, transcriptHash: new Uint8Array(32) };
		assert.equal(await refusesDid({ ...base, signIn: false }), null);
		assert.equal(await refusesDid({ ...base, signIn: false, required: true }), 'DID_REQUIRED');
	});
});

describe('sign-in vectors: the commitment of an in-band pairing', () => {
	for (const v of S.commitments) {
		test(`${v.name}: ${v.expected}`, async () => {
			const nonceC = fromHex(v.revealedNonceHex);
			const did = v.revealedDid ?? undefined;
			const computed = await inBandCommitment({ nonceC, did, signIn: true });
			// Check 2 of step 2: a nonce of 32 bytes and the commitment, before the DID is looked at.
			const matches = nonceC.length === 32 && toHex(computed) === v.commitmentHex;
			assert.equal(matches, v.expected !== 'COMMITMENT_MISMATCH');
			if (v.name === 'nonce-too-long') {
				assert.equal(toHex(computed), v.commitmentHex, 'only the length tells it apart');
			}
			if (matches && v.expected !== 'PASSES') {
				const refused = await refusesDid({
					did,
					proof: undefined,
					transcriptHash: new Uint8Array(32),
					signIn: true
				});
				assert.equal(refused, v.expected);
			}
		});
	}

	test('as the consumer: the commitment of did-committed', async () => {
		const v = S.commitments.find((x) => x.name === 'did-committed');
		const nonceC = fromHex(v.nonceCHex);
		const computed = await inBandCommitment({ nonceC, did: v.revealedDid, signIn: true });
		assert.equal(toHex(computed), v.commitmentHex);
	});
});
