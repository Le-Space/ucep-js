// SPDX-License-Identifier: MIT
// What a provider decides in a sign-in and in a replacement (ucep-auth.md
// §5.3, §6.3), as functions of what it holds and what it was sent. They keep
// no state: the provider (provider.js) holds the grants, the pending sign-ins
// and the sessions, and takes both PeerIds from the connection. Checked
// against the spec's test vectors (sign-in-v1.json).

import { constantTimeEqual } from './crypto.js';
import { checkStatement } from './did.js';
import {
	replaceProof,
	replacedProof,
	signInAsk,
	signInProofA,
	signInProofC,
	signInProofP,
	signInTranscript
} from './transcript.js';

const NO_BYTES = new Uint8Array();

/**
 * @typedef {object} HeldGrant what a check needs of a grant the provider holds
 * @property {Uint8Array} secret
 * @property {string} did
 * @property {boolean} [expired]
 */

/**
 * The first request (§6.3 step 2): whether `proofA` verifies for a grant the provider holds. For
 * a `grantId` it does not hold (`grant` is null: unknown, revoked or replaced) it computes the
 * HMAC all the same, under `ownKey`, so that the answer takes the same time.
 *
 * @param {object} p
 * @param {HeldGrant | null} p.grant
 * @param {Uint8Array} p.ownKey a random key of the provider's own, for a grant it does not hold
 * @param {string} p.extensionId
 * @param {string} p.grantId as sent
 * @param {string} p.providerPeerId its own
 * @param {string} p.consumerPeerId `connection.remotePeer`
 * @param {Uint8Array} p.nonceC
 * @param {Uint8Array} p.proofA
 */
export async function provesAsk({
	grant,
	ownKey,
	extensionId,
	grantId,
	providerPeerId,
	consumerPeerId,
	nonceC,
	proofA
}) {
	const ask = signInAsk({ extensionId, grantId, providerPeerId, consumerPeerId, nonceC });
	const expected = await signInProofA(grant ? grant.secret : ownKey, ask);
	const equal = constantTimeEqual(expected, proofA ?? NO_BYTES);
	return equal && Boolean(grant);
}

/**
 * The provider's `PENDING` (§6.3 step 2): the transcript of this sign-in and `proofP` over it.
 *
 * @param {object} p
 * @param {Uint8Array} p.secret
 * @param {string} p.extensionId
 * @param {string} p.grantId
 * @param {string} p.signInId
 * @param {string} p.providerPeerId
 * @param {string} p.consumerPeerId
 * @param {Uint8Array} p.nonceC
 * @param {Uint8Array} p.nonceP
 */
export async function provePending({ secret, ...lines }) {
	const transcript = signInTranscript(lines);
	return { transcript, proofP: await signInProofP(secret, transcript) };
}

/**
 * The second request (§6.3 step 4), checks 2 to 5 in their order. Check 1, that the pending
 * sign-in exists and belongs to this connection and that its grant is still held, is the
 * caller's: it holds that state.
 *
 * @param {object} p
 * @param {HeldGrant} p.grant
 * @param {Uint8Array} p.transcript the eight lines, built from the pending sign-in and the connection
 * @param {Uint8Array} p.proofC
 * @param {string} p.did the request's `did`
 * @param {Uint8Array} p.statement
 * @param {import('./did.js').DidProof} p.statementProof
 * @param {string} p.consumerPeerId `connection.remotePeer`
 * @param {number} p.now Unix seconds
 * @param {boolean} [p.allowRaw] the extension's document allows a RAW statement
 * @returns {Promise<{ code: 'GRANTED', expiresAt: number } | { code: 'SIGN_IN_FAILED' | 'GRANT_EXPIRED' | 'STATEMENT_REFUSED' | 'DID_MISMATCH', rule?: string }>}
 *   `expiresAt`: the statement's end, Unix seconds, with which the session ends
 */
export async function opensSession({
	grant,
	transcript,
	proofC,
	did,
	statement,
	statementProof,
	consumerPeerId,
	now,
	allowRaw = false
}) {
	const sent = statement instanceof Uint8Array ? statement : NO_BYTES;
	const expected = await signInProofC(grant.secret, transcript, sent);
	if (!constantTimeEqual(expected, proofC ?? NO_BYTES)) return { code: 'SIGN_IN_FAILED' };
	if (grant.expired) return { code: 'GRANT_EXPIRED' };
	const checked = await checkStatement({
		statement: sent,
		proof: statementProof,
		peerId: consumerPeerId,
		now,
		allowRaw
	});
	if (!checked.ok) return { code: 'STATEMENT_REFUSED', rule: checked.rule };
	if (did !== checked.did) return { code: 'STATEMENT_REFUSED', rule: 'did-field' };
	// Not said before the statement's proof has verified (§6.3).
	if (checked.did !== grant.did) return { code: 'DID_MISMATCH' };
	return { code: 'GRANTED', expiresAt: checked.expiresAt };
}

/**
 * The three conditions of a replacement (§5.3): the provider holds the named grant, `replaceProof`
 * verifies under its secret, and the new pairing binds that grant's DID. One answer for all three,
 * and one HMAC whatever it holds.
 *
 * @param {object} p
 * @param {HeldGrant | null} p.grant the grant `replaceGrantId` names; null when the provider does
 *   not hold it for this extension, or it was revoked or replaced
 * @param {Uint8Array} p.ownKey
 * @param {Uint8Array} p.transcript of the pairing the proof is sent in
 * @param {Uint8Array} p.proof `replaceProof`
 * @param {string} p.did the DID the new pairing binds
 */
export async function replaces({ grant, ownKey, transcript, proof, did }) {
	const expected = await replaceProof(grant ? grant.secret : ownKey, transcript);
	const equal = constantTimeEqual(expected, proof ?? NO_BYTES);
	return equal && Boolean(grant) && grant?.did === did;
}

/**
 * Whether a `GRANTED` proves the replacement back (§5.3): the consumer drops its old record only
 * then.
 *
 * @param {object} p
 * @param {Uint8Array} p.oldSecret
 * @param {Uint8Array} p.transcript of the pairing
 * @param {string} p.newGrantId as `GRANTED` carries it
 * @param {Uint8Array | undefined} p.proof `replacedProof`
 */
export async function provesReplaced({ oldSecret, transcript, newGrantId, proof }) {
	if (!(proof instanceof Uint8Array) || proof.length !== 32) return false;
	return constantTimeEqual(await replacedProof(oldSecret, transcript, newGrantId), proof);
}
