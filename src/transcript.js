// SPDX-License-Identifier: MIT
// Pairing transcripts, the invitation proof and the short authentication
// string (ucep-auth.md §4, §5.2); since wire revision 3 also the statement
// (§6.2), the texts and proofs of a sign-in (§6.3) and the proofs of a
// replacement (§4, §5.3). Deterministic; checked against the spec's test
// vectors.

import { concat, hmacSha256, sha256, toHex, utf8 } from './crypto.js';

/** Scopes sorted by their UTF-8 bytes, joined with ",". @param {string[]} scopes */
export function scopeLine(scopes) {
	return [...scopes]
		.sort((a, b) => {
			const x = utf8(a);
			const y = utf8(b);
			for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
			return x.length - y.length;
		})
		.join(',');
}

/**
 * The invitation-mode transcript (§4): seven lines.
 *
 * @param {{ extensionId: string, invitationId: string, providerPeerId: string, consumerPeerId: string, scopes: string[], did?: string }} p
 */
export function invitationTranscript(p) {
	return utf8(
		[
			'ucep-pair-v1',
			p.extensionId,
			p.invitationId,
			p.providerPeerId,
			p.consumerPeerId,
			scopeLine(p.scopes),
			p.did ?? ''
		].join('\n')
	);
}

/**
 * The in-band transcript (§5.2): nine lines.
 *
 * @param {{ extensionId: string, pairingId: string, providerPeerId: string, consumerPeerId: string, scopes: string[], did?: string, nonceC: Uint8Array, nonceP: Uint8Array }} p
 */
export function inBandTranscript(p) {
	return utf8(
		[
			'ucep-pair-inband-v1',
			p.extensionId,
			p.pairingId,
			p.providerPeerId,
			p.consumerPeerId,
			scopeLine(p.scopes),
			p.did ?? '',
			toHex(p.nonceC),
			toHex(p.nonceP)
		].join('\n')
	);
}

/**
 * The commitment of an in-band pairing (§5.2, step 1). At a provider that offers sign-in it covers
 * the DID of step 2 beside `nonceC`, so that every part of the transcript the consumer chooses is
 * fixed before it learns `nonceP`; elsewhere `nonceC` alone, as in revision 2. The provider goes
 * by whether it offers sign-in, the consumer by `signIn` in the manifest.
 *
 * @param {{ nonceC: Uint8Array, did?: string, signIn: boolean }} p `did`: the DID of step 2
 */
export const inBandCommitment = ({ nonceC, did = '', signIn }) =>
	sha256(signIn ? concat(nonceC, utf8(did)) : nonceC);

/** HMAC-SHA256(secret, transcript) @param {Uint8Array} secret @param {Uint8Array} transcript */
export const pairingProof = (secret, transcript) => hmacSha256(secret, transcript);

/** @param {Uint8Array} transcript */
export const transcriptHash = (transcript) => sha256(transcript);

/**
 * Six digits: the first four bytes of the transcript hash, big-endian,
 * modulo 1 000 000.
 *
 * @param {Uint8Array} hash
 */
export function shortAuthString(hash) {
	const n = ((hash[0] << 24) >>> 0) + (hash[1] << 16) + (hash[2] << 8) + hash[3];
	return String(n % 1_000_000).padStart(6, '0');
}

// ---------------------------------------------------------------- the statement (§6.2)

/** The longest a statement may last: 24 hours, in seconds. */
export const STATEMENT_SECONDS = 86_400;
/** How far ahead of the provider's clock a statement may be issued, in seconds. */
export const STATEMENT_AHEAD_SECONDS = 120;

/** A time in a statement: 1 to 15 decimal digits, no sign, no leading zeros. */
const TIME = /^(0|[1-9][0-9]{0,14})$/;

/**
 * The statement (§6.2): five lines. The DID's key signs SHA-256 of these bytes.
 *
 * @param {{ did: string, peerId: string, issuedAt: number, expiresAt: number }} p times in Unix seconds
 */
export function statementText(p) {
	for (const t of [p.issuedAt, p.expiresAt]) {
		if (!Number.isSafeInteger(t) || !TIME.test(String(t))) throw new Error('Not a statement time');
	}
	for (const line of [p.did, p.peerId]) {
		if (typeof line !== 'string' || !line || /[\r\n]/.test(line)) throw new Error('Not a line');
	}
	return utf8(
		['ucep-session-v1', p.did, p.peerId, String(p.issuedAt), String(p.expiresAt)].join('\n')
	);
}

/**
 * Read a statement: exactly the five lines, or null.
 *
 * @param {Uint8Array} bytes
 * @returns {{ did: string, peerId: string, issuedAt: number, expiresAt: number } | null}
 */
export function parseStatement(bytes) {
	let text;
	try {
		text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		return null;
	}
	const lines = text.split('\n');
	if (lines.length !== 5 || lines[0] !== 'ucep-session-v1') return null;
	const [, did, peerId, issued, end] = lines;
	if (!TIME.test(issued) || !TIME.test(end)) return null;
	return { did, peerId, issuedAt: Number(issued), expiresAt: Number(end) };
}

// ---------------------------------------------------------------- signing in (§6.3)

/**
 * `ask`, six lines: what the first request of a sign-in proves.
 *
 * @param {{ extensionId: string, grantId: string, providerPeerId: string, consumerPeerId: string, nonceC: Uint8Array }} p
 */
export function signInAsk(p) {
	return utf8(
		[
			'ucep-sign-in-v1',
			p.extensionId,
			p.grantId,
			p.providerPeerId,
			p.consumerPeerId,
			toHex(p.nonceC)
		].join('\n')
	);
}

/**
 * The sign-in transcript, eight lines: what `proofP` and `proofC` prove.
 *
 * @param {{ extensionId: string, grantId: string, signInId: string, providerPeerId: string, consumerPeerId: string, nonceC: Uint8Array, nonceP: Uint8Array }} p
 */
export function signInTranscript(p) {
	return utf8(
		[
			'ucep-sign-in-v1',
			p.extensionId,
			p.grantId,
			p.signInId,
			p.providerPeerId,
			p.consumerPeerId,
			toHex(p.nonceC),
			toHex(p.nonceP)
		].join('\n')
	);
}

/** proofA = HMAC-SHA256(grantSecret, "ask\n" ‖ ask) @param {Uint8Array} secret @param {Uint8Array} ask */
export const signInProofA = (secret, ask) => hmacSha256(secret, concat(utf8('ask\n'), ask));

/** proofP = HMAC-SHA256(grantSecret, "provider\n" ‖ transcript) @param {Uint8Array} secret @param {Uint8Array} transcript */
export const signInProofP = (secret, transcript) =>
	hmacSha256(secret, concat(utf8('provider\n'), transcript));

/**
 * proofC = HMAC-SHA256(grantSecret, "consumer\n" ‖ transcript ‖ "\n" ‖ hex(SHA-256(statement)))
 *
 * @param {Uint8Array} secret @param {Uint8Array} transcript @param {Uint8Array} statement
 */
export async function signInProofC(secret, transcript, statement) {
	return hmacSha256(
		secret,
		concat(utf8('consumer\n'), transcript, utf8(`\n${toHex(await sha256(statement))}`))
	);
}

// ---------------------------------------------------------------- replacing a grant (§4, §5.3)

/**
 * replaceProof = HMAC-SHA256(oldGrantSecret, "replace\n" ‖ transcript), over the transcript of the
 * pairing it is sent in: seven lines with an invitation, nine in-band.
 *
 * @param {Uint8Array} oldSecret @param {Uint8Array} transcript
 */
export const replaceProof = (oldSecret, transcript) =>
	hmacSha256(oldSecret, concat(utf8('replace\n'), transcript));

/**
 * replacedProof = HMAC-SHA256(oldGrantSecret, "replaced\n" ‖ transcript ‖ "\n" ‖ newGrantId)
 *
 * @param {Uint8Array} oldSecret @param {Uint8Array} transcript @param {string} newGrantId
 */
export const replacedProof = (oldSecret, transcript, newGrantId) =>
	hmacSha256(oldSecret, concat(utf8('replaced\n'), transcript, utf8(`\n${newGrantId}`)));
