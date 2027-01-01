// SPDX-License-Identifier: MIT
// Binding a DID to a pairing (ucep-auth.md §9): `did:key` with an Ed25519 or
// a P-256 key, proved by a signature over the transcript hash – made
// directly (RAW) or by a passkey (WEBAUTHN). Since wire revision 3 also the
// statement of a sign-in (§6.2): the same kind of proof over
// SHA-256(statement), checked more strictly. WebCrypto only.

import { concat, sha256, toBase64url } from './crypto.js';
import { LIMITS } from './protocol.js';
import { STATEMENT_AHEAD_SECONDS, STATEMENT_SECONDS, parseStatement } from './transcript.js';

const subtle = globalThis.crypto.subtle;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** @param {string} text */
function base58btcDecode(text) {
	let n = 0n;
	for (const c of text) {
		const i = B58.indexOf(c);
		if (i < 0) throw new Error('Not base58btc');
		n = n * 58n + BigInt(i);
	}
	/** @type {number[]} */
	const bytes = [];
	while (n > 0n) {
		bytes.unshift(Number(n & 0xffn));
		n >>= 8n;
	}
	let zeros = 0;
	while (text[zeros] === '1') zeros++;
	return Uint8Array.from([...new Array(zeros).fill(0), ...bytes]);
}

/** @param {Uint8Array} bytes */
function base58btcEncode(bytes) {
	let n = 0n;
	for (const b of bytes) n = (n << 8n) | BigInt(b);
	let text = '';
	while (n > 0n) {
		text = B58[Number(n % 58n)] + text;
		n /= 58n;
	}
	let zeros = 0;
	while (bytes[zeros] === 0) zeros++;
	return '1'.repeat(zeros) + text;
}

// P-256 curve constants, to decompress a public key (WebCrypto takes only uncompressed ones).
const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

/** @param {bigint} base @param {bigint} exp @param {bigint} mod */
function modPow(base, exp, mod) {
	let result = 1n;
	let b = base % mod;
	let e = exp;
	while (e > 0n) {
		if (e & 1n) result = (result * b) % mod;
		b = (b * b) % mod;
		e >>= 1n;
	}
	return result;
}

/** @param {bigint} n */
const bytes32 = (n) =>
	Uint8Array.from(n.toString(16).padStart(64, '0').match(/../g) ?? [], (h) => parseInt(h, 16));

/** @param {Uint8Array} bytes big-endian */
const bigint = (bytes) =>
	BigInt(`0x${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('') || '0'}`);

/** 33-byte compressed → 65-byte uncompressed P-256 point. @param {Uint8Array} compressed */
export function decompressP256(compressed) {
	if (compressed.length !== 33 || (compressed[0] !== 2 && compressed[0] !== 3)) {
		throw new Error('Not a compressed P-256 key');
	}
	const x = BigInt(
		`0x${Array.from(compressed.slice(1), (b) => b.toString(16).padStart(2, '0')).join('')}`
	);
	const rhs = (((x * x * x - 3n * x + B) % P) + P) % P;
	let y = modPow(rhs, (P + 1n) / 4n, P);
	if ((y * y) % P !== rhs) throw new Error('Not a point on P-256');
	if ((y & 1n) !== BigInt(compressed[0] & 1)) y = P - y;
	return concat(Uint8Array.of(4), bytes32(x), bytes32(y));
}

/**
 * @param {string} did
 * @returns {{ type: 'Ed25519' | 'P-256', publicKey: Uint8Array }}
 */
export function parseDidKey(did) {
	// A did:key of either type is under 60 characters; base58 decoding is quadratic.
	if (typeof did !== 'string' || did.length > 128) throw new Error('did:key too long');
	if (!did.startsWith('did:key:z')) throw new Error('Only did:key with base58btc is supported');
	const bytes = base58btcDecode(did.slice('did:key:z'.length));
	if (bytes[0] === 0xed && bytes[1] === 0x01 && bytes.length === 34) {
		return { type: 'Ed25519', publicKey: bytes.slice(2) };
	}
	if (bytes[0] === 0x80 && bytes[1] === 0x24 && bytes.length === 35) {
		return { type: 'P-256', publicKey: decompressP256(bytes.slice(2)) };
	}
	throw new Error('Unsupported did:key type');
}

/**
 * The spelling of a `did:key` that a provider verifies (ucep-auth.md §9) and the did:key spec
 * uses: for P-256 the compressed point (33 bytes). Some passkey providers spell the same P-256 key
 * with the uncompressed point (multicodec 0x1200, then 0x04 ‖ x ‖ y, 65 bytes); that becomes the
 * compressed spelling. The key, and every signature it makes, stay the same. Any other `did:key`
 * a provider takes (Ed25519, P-256 already compressed) comes back unchanged.
 *
 * @param {string} did
 * @returns {string}
 * @throws when `did` is not a `did:key` with an Ed25519 or a P-256 key, or its point is not on P-256
 */
export function canonicalDidKey(did) {
	if (typeof did !== 'string' || did.length > 128) throw new Error('did:key too long');
	if (!did.startsWith('did:key:z')) throw new Error('Only did:key with base58btc is supported');
	const bytes = base58btcDecode(did.slice('did:key:z'.length));
	if (bytes[0] === 0x80 && bytes[1] === 0x24 && bytes.length === 67) {
		if (bytes[2] !== 4) throw new Error('Not an uncompressed P-256 key');
		const x = bigint(bytes.slice(3, 35));
		const y = bigint(bytes.slice(35));
		const rhs = (((x * x * x - 3n * x + B) % P) + P) % P;
		if (x >= P || y >= P || (y * y) % P !== rhs) throw new Error('Not a point on P-256');
		const compressed = concat(Uint8Array.of(0x80, 0x24, 2 | Number(y & 1n)), bytes.slice(3, 35));
		return `did:key:z${base58btcEncode(compressed)}`;
	}
	parseDidKey(did); // throws for anything a provider would not take
	return did;
}

/** An ASN.1 DER ECDSA signature → IEEE P1363 (r ‖ s, 64 bytes). @param {Uint8Array} der */
export function derToRaw(der) {
	if (der[0] !== 0x30) throw new Error('Not a DER signature');
	let at = 2;
	/** @returns {Uint8Array} */
	const int = () => {
		if (der[at] !== 0x02) throw new Error('Not a DER signature');
		const len = der[at + 1];
		let v = der.slice(at + 2, at + 2 + len);
		at += 2 + len;
		while (v.length > 32 && v[0] === 0) v = v.slice(1);
		if (v.length > 32) throw new Error('Not a P-256 signature');
		return concat(new Uint8Array(32 - v.length), v);
	};
	return concat(int(), int());
}

/**
 * @param {{ type: 'Ed25519' | 'P-256', publicKey: Uint8Array }} key
 * @param {Uint8Array} signature Ed25519: 64 bytes; P-256: r ‖ s
 * @param {Uint8Array} data
 */
async function verify(key, signature, data) {
	if (key.type === 'Ed25519') {
		const k = await subtle.importKey('raw', key.publicKey, { name: 'Ed25519' }, false, ['verify']);
		return subtle.verify('Ed25519', k, signature, data);
	}
	const k = await subtle.importKey(
		'raw',
		key.publicKey,
		{ name: 'ECDSA', namedCurve: 'P-256' },
		false,
		['verify']
	);
	return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, signature, data);
}

/**
 * @typedef {object} DidProof as in messages.proto
 * @property {'RAW' | 'WEBAUTHN' | 'FORMAT_UNSPECIFIED'} format
 * @property {Uint8Array} signature
 * @property {Uint8Array} [authenticatorData]
 * @property {Uint8Array} [clientDataJSON]
 */

/** Flags of `authenticatorData`: user present, user verified. */
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;

/**
 * The checks of §9 on a WebAuthn assertion, without its flags: the type, the challenge and the
 * signature. The relying party ID and the origin are not checked: a provider cannot know them.
 *
 * @param {{ type: 'Ed25519' | 'P-256', publicKey: Uint8Array }} key
 * @param {DidProof} proof
 * @param {Uint8Array} challenge
 * @returns {Promise<{ verified: boolean, flags: number }>}
 */
async function assertion(key, proof, challenge) {
	if (key.type !== 'P-256') return { verified: false, flags: 0 };
	const authData = proof.authenticatorData ?? new Uint8Array();
	const clientDataJSON = proof.clientDataJSON ?? new Uint8Array();
	const client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clientDataJSON));
	if (client === null || typeof client !== 'object') return { verified: false, flags: 0 };
	if (client.type !== 'webauthn.get') return { verified: false, flags: 0 };
	if (client.challenge !== toBase64url(challenge)) return { verified: false, flags: 0 };
	if (authData.length < 37) return { verified: false, flags: 0 };
	const signed = concat(authData, await sha256(clientDataJSON));
	const verified = await verify(key, derToRaw(proof.signature), signed);
	return { verified, flags: authData[32] };
}

/**
 * Whether `proof` shows that the holder of `did` signed `transcriptHash`.
 *
 * This is the DID proof of a pairing (§9): a passkey's assertion needs the UP flag. It is not the
 * check of a statement, which `checkStatement` makes: a provider MUST NOT take one for the other.
 *
 * @param {string} did
 * @param {DidProof} proof
 * @param {Uint8Array} transcriptHash
 */
export async function verifyDidProof(did, proof, transcriptHash) {
	try {
		const key = parseDidKey(did);
		if (proof.format === 'RAW') return await verify(key, proof.signature, transcriptHash);
		if (proof.format !== 'WEBAUTHN') return false;
		const { verified, flags } = await assertion(key, proof, transcriptHash);
		return verified && (flags & FLAG_UP) !== 0; // user present
	} catch {
		return false;
	}
}

/**
 * The checks on the DID of a pairing, in both modes (§5.1 checks 6 and 7, §5.2 checks 3 and 4).
 *
 * At a provider that offers sign-in, the DID's key signs the statements afterwards, so its proof has
 * to be of a kind that a statement may have (§9): `WEBAUTHN` with the UV flag beside the UP flag, or
 * `RAW` where the extension's document allows it. Otherwise the consumer would pair and then never
 * sign in. A provider that does not offer sign-in asks for the UP flag only.
 *
 * @param {object} p
 * @param {string | undefined} p.did
 * @param {DidProof | undefined} p.proof
 * @param {Uint8Array} p.transcriptHash
 * @param {boolean} p.signIn the provider offers sign-in
 * @param {boolean} [p.allowRaw] the extension's document allows a RAW statement
 * @param {boolean} [p.required] the extension's document requires a DID
 * @returns {Promise<'DID_REQUIRED' | 'DID_SIGNATURE_INVALID' | null>} null when the pairing may go on
 */
export async function refusesDid({
	did,
	proof,
	transcriptHash,
	signIn,
	allowRaw = false,
	required = false
}) {
	if (!did) return signIn || required ? 'DID_REQUIRED' : null;
	if (signIn) {
		if (proof?.format === 'RAW' && !allowRaw) return 'DID_REQUIRED';
		// Too short to hold flags: a proof that does not verify, below.
		const authData = proof?.format === 'WEBAUTHN' ? proof.authenticatorData : undefined;
		if (authData && authData.length >= 37 && (authData[32] & FLAG_UV) === 0) return 'DID_REQUIRED';
	}
	const verified = await verifyDidProof(did, /** @type {DidProof} */ (proof ?? {}), transcriptHash);
	return verified ? null : 'DID_SIGNATURE_INVALID';
}

/**
 * @typedef {'form' | 'proof-format' | 'proof' | 'user-verification' | 'peer' | 'lifetime' | 'issued-ahead' | 'ended'} StatementRule
 *   why a statement is refused; the names of the spec's test vectors
 */

/**
 * What a provider checks of a statement and its proof (ucep-auth.md §6.2), and a consumer of the
 * one it is about to keep. The proof is over SHA-256(statement), in place of the transcript hash
 * of a pairing:
 *
 * - `WEBAUTHN`, the rule: the assertion of §9, and both the UP and the UV flag (user verified);
 * - `RAW`: only with `allowRaw`, that is where the extension's document says explicitly that a
 *   statement may be RAW.
 *
 * @param {object} p
 * @param {Uint8Array} p.statement the five lines, as sent
 * @param {DidProof} p.proof
 * @param {string} p.peerId the PeerId the statement must name: `connection.remotePeer`, never a field of a message
 * @param {number} p.now the checker's clock, Unix seconds
 * @param {boolean} [p.allowRaw]
 * @returns {Promise<{ ok: true, did: string, peerId: string, issuedAt: number, expiresAt: number } | { ok: false, rule: StatementRule }>}
 */
export async function checkStatement({ statement, proof, peerId, now, allowRaw = false }) {
	/** @param {StatementRule} rule */
	const refused = (rule) => /** @type {const} */ ({ ok: false, rule });
	if (!(statement instanceof Uint8Array) || !proof) return refused('form');
	const size =
		statement.length +
		(proof.signature?.length ?? 0) +
		(proof.authenticatorData?.length ?? 0) +
		(proof.clientDataJSON?.length ?? 0);
	if (size > LIMITS.statement) return refused('form');
	const parsed = parseStatement(statement);
	if (!parsed) return refused('form');
	if (proof.format !== 'WEBAUTHN' && !(proof.format === 'RAW' && allowRaw)) {
		return refused('proof-format');
	}
	// A DID whose key cannot be read from the DID is a proof that does not verify.
	let flags = FLAG_UP | FLAG_UV;
	try {
		const key = parseDidKey(parsed.did);
		const challenge = await sha256(statement);
		if (proof.format === 'RAW') {
			if (!(await verify(key, proof.signature, challenge))) return refused('proof');
		} else {
			const a = await assertion(key, proof, challenge);
			if (!a.verified) return refused('proof');
			flags = a.flags;
		}
	} catch {
		return refused('proof');
	}
	// A statement takes the UV flag beside the UP flag that §9 asks for.
	if ((flags & FLAG_UP) === 0 || (flags & FLAG_UV) === 0) return refused('user-verification');
	if (parsed.peerId !== peerId) return refused('peer');
	const { issuedAt, expiresAt } = parsed;
	if (expiresAt <= issuedAt || expiresAt - issuedAt > STATEMENT_SECONDS) return refused('lifetime');
	if (issuedAt > now + STATEMENT_AHEAD_SECONDS) return refused('issued-ahead');
	if (now > expiresAt) return refused('ended');
	return { ok: true, ...parsed };
}
