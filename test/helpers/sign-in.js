// SPDX-License-Identifier: MIT
// For the sign-in tests: libp2p nodes over the in-memory transport, keys made
// here (a passkey that sets the flags it is told to, a key that lies in the
// app), and a client that sends single messages, for what the library's own
// consumer never sends. All data made up.
import { createLibp2p } from 'libp2p';
import { memory } from '@libp2p/memory';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { identify, identifyPush } from '@libp2p/identify';
import { pbStream } from '@libp2p/utils';

import {
	inBandCommitment,
	inBandTranscript,
	invitationTranscript,
	messages,
	pairingProof,
	parseInvitation,
	shortAuthString,
	signInAsk,
	signInProofA,
	signInProofC,
	signInTranscript,
	statementText,
	transcriptHash
} from '../../src/index.js';
import { concat, fromHex, randomBytes, sha256, toBase64url, utf8 } from '../../src/crypto.js';

const subtle = globalThis.crypto.subtle;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export const UP = 0x01;
export const UV = 0x04;
export const PROTOCOL = '/uc/extension/invoice/0.1.0';

export const MANIFEST = {
	id: 'invoice',
	name: 'Rechnungen (Test)',
	version: '0.1.0',
	scopes: [
		{ name: 'invoice:eigenbeleg:create', description: 'Eigenbelege erstellen' },
		{ name: 'invoice:document:read', description: 'Dokumente lesen' }
	]
};
export const READ = 'invoice:document:read';
export const CREATE = 'invoice:eigenbeleg:create';

/**
 * @param {string} name
 * @param {{ privateKey?: any, address?: string }} [options] the same key gives the same PeerId
 */
export async function node(name, { privateKey, address } = {}) {
	return createLibp2p({
		...(privateKey ? { privateKey } : {}),
		addresses: { listen: [address ?? `/memory/${name}-${Math.random().toString(36).slice(2)}`] },
		transports: [memory()],
		connectionEncrypters: [noise()],
		streamMuxers: [yamux()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
}

/** The libp2p key of a node, for another one with the same PeerId. @param {any} n */
export const keyOf = (n) => n.components.privateKey;

/** @param {Uint8Array} bytes */
function base58btc(bytes) {
	let n = 0n;
	for (const b of bytes) n = (n << 8n) | BigInt(b);
	let out = '';
	while (n > 0n) {
		out = B58[Number(n % 58n)] + out;
		n /= 58n;
	}
	return out;
}

/** P1363 r ‖ s → ASN.1 DER, as an authenticator returns it. @param {Uint8Array} raw */
function rawToDer(raw) {
	/** @param {Uint8Array} v */
	const int = (v) => {
		let i = 0;
		while (i < v.length - 1 && v[i] === 0) i++;
		const x = v[i] & 0x80 ? concat(Uint8Array.of(0), v.slice(i)) : v.slice(i);
		return concat(Uint8Array.of(0x02, x.length), x);
	};
	const body = concat(int(raw.slice(0, 32)), int(raw.slice(32)));
	return concat(Uint8Array.of(0x30, body.length), body);
}

/** A passkey: every assertion is counted, as each one is a prompt. */
export async function passkey() {
	const keys = /** @type {CryptoKeyPair} */ (
		await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
	);
	const raw = new Uint8Array(await subtle.exportKey('raw', keys.publicKey));
	const compressed = concat(Uint8Array.of(2 + (raw[64] & 1)), raw.slice(1, 33));
	const did = `did:key:z${base58btc(concat(Uint8Array.of(0x80, 0x24), compressed))}`;
	const key = {
		did,
		prompts: 0,
		flags: UP | UV,
		/** @param {Uint8Array} challenge @param {number} [flags] */
		async assert(challenge, flags = key.flags) {
			key.prompts++;
			const authenticatorData = concat(
				await sha256(utf8('app.example')),
				Uint8Array.of(flags, 0, 0, 0, 0)
			);
			const clientDataJSON = utf8(
				JSON.stringify({
					type: 'webauthn.get',
					challenge: toBase64url(challenge),
					origin: 'https://app.example'
				})
			);
			const signed = concat(authenticatorData, await sha256(clientDataJSON));
			const signature = rawToDer(
				new Uint8Array(
					await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, signed)
				)
			);
			return {
				format: /** @type {const} */ ('WEBAUTHN'),
				signature,
				authenticatorData,
				clientDataJSON
			};
		}
	};
	return key;
}

/** A key that lies in the app: Ed25519, RAW. */
export async function appKey() {
	const keys = /** @type {CryptoKeyPair} */ (
		await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
	);
	const pub = new Uint8Array(await subtle.exportKey('raw', keys.publicKey));
	return {
		did: `did:key:z${base58btc(concat(Uint8Array.of(0xed, 0x01), pub))}`,
		/** @param {Uint8Array} hash */
		sign: async (hash) => ({
			format: /** @type {const} */ ('RAW'),
			signature: new Uint8Array(await subtle.sign({ name: 'Ed25519' }, keys.privateKey, hash))
		})
	};
}

/** @param {() => boolean | Promise<boolean>} cond */
export async function until(cond, ms = 5000) {
	const end = Date.now() + ms;
	while (!(await cond())) {
		if (Date.now() > end) throw new Error('timed out');
		await new Promise((r) => setTimeout(r, 10));
	}
}

/**
 * Let the waits that `isOne` picks pass at once, and note them: a test of how long the library waits
 * does not wait that long itself.
 *
 * @param {any} t the test @param {(ms: number) => boolean} isOne
 * @returns {number[]} the waits so far, ms
 */
export function shortWaits(t, isOne) {
	const real = globalThis.setTimeout;
	/** @type {number[]} */ const waits = [];
	t.after(() => (globalThis.setTimeout = real));
	globalThis.setTimeout = /** @type {any} */ (
		(/** @type {any} */ fn, /** @type {number} */ ms, /** @type {any[]} */ ...args) => {
			if (!isOne(ms)) return real(fn, ms, ...args);
			waits.push(ms);
			return real(fn, 1, ...args);
		}
	);
	return waits;
}

/**
 * Let the time limits that `isOne` picks end after 50 ms, and note them.
 *
 * @param {any} t the test @param {(ms: number) => boolean} isOne
 * @returns {number[]} the limits so far, ms
 */
export function shortLimits(t, isOne) {
	const real = AbortSignal.timeout;
	/** @type {number[]} */ const limits = [];
	t.after(() => (AbortSignal.timeout = real));
	AbortSignal.timeout = (ms) => {
		if (!isOne(ms)) return real.call(AbortSignal, ms);
		limits.push(ms);
		return real.call(AbortSignal, 50);
	};
	return limits;
}

/**
 * One message on this very connection, and the answer.
 *
 * @param {any} connection @param {any} request
 */
export async function send(connection, request, protocol = PROTOCOL) {
	const stream = await connection.newStream(protocol, { runOnLimitedConnection: true });
	const pb = pbStream(stream, { maxDataLength: 1024 * 1024 });
	const signal = AbortSignal.timeout(10_000);
	await pb.write(request, messages.Request, { signal });
	const response = await pb.read(messages.Response, { signal });
	await stream.close().catch(() => {});
	return /** @type {any} */ (response);
}

let requests = 0;
/** @param {any} connection @param {string} command @param {any} [args] @param {string} [requestId] */
export const command = async (
	connection,
	command,
	args = {},
	requestId = `made-up-request-${++requests}`
) =>
	(
		await send(connection, {
			command: {
				requestId,
				extensionId: 'invoice',
				command,
				args: [],
				argsJson: JSON.stringify(args),
				timestamp: BigInt(Date.now())
			}
		})
	).command;

const seconds = () => Math.floor(Date.now() / 1000);

/**
 * A statement by a passkey.
 *
 * @param {Awaited<ReturnType<typeof passkey>>} key
 * @param {string} peerId
 * @param {{ issuedAt?: number, expiresAt?: number, flags?: number }} [options]
 */
export async function statementOf(key, peerId, { issuedAt, expiresAt, flags } = {}) {
	const from = issuedAt ?? seconds();
	const statement = statementText({
		did: key.did,
		peerId,
		issuedAt: from,
		expiresAt: expiresAt ?? from + 86_400
	});
	return { did: key.did, statement, proof: await key.assert(await sha256(statement), flags) };
}

/**
 * The first request of a sign-in, by hand.
 *
 * @param {any} connection
 * @param {{ grantId: string, secret: Uint8Array }} grant
 * @param {{ consumerPeerId: string, nonceC?: Uint8Array, change?: (request: any) => any }} options
 */
export async function askSignIn(connection, grant, { consumerPeerId, nonceC, change }) {
	const lines = {
		extensionId: 'invoice',
		grantId: grant.grantId,
		providerPeerId: connection.remotePeer.toString(),
		consumerPeerId,
		nonceC: nonceC ?? randomBytes(32)
	};
	const request = {
		extensionId: 'invoice',
		grantId: grant.grantId,
		nonce: lines.nonceC,
		proof: await signInProofA(grant.secret, signInAsk(lines))
	};
	const answer = (await send(connection, { signIn: change ? change(request) : request })).signIn;
	const transcript =
		answer.status === 'PENDING'
			? signInTranscript({ ...lines, signInId: answer.signInId, nonceP: answer.nonce })
			: null;
	return { answer, transcript, request };
}

/**
 * The second request of a sign-in, by hand.
 *
 * @param {any} connection
 * @param {{ secret: Uint8Array }} grant
 * @param {any} asked
 * @param {{ did: string, statement: Uint8Array, proof: any }} statement
 * @param {(request: any) => any} [change]
 */
export async function finishSignIn(connection, grant, asked, statement, change = (r) => r) {
	const request = change({
		extensionId: 'invoice',
		signInId: asked.answer.signInId,
		did: statement.did,
		statement: statement.statement,
		statementProof: statement.proof,
		proof: await signInProofC(grant.secret, asked.transcript, statement.statement)
	});
	return { answer: (await send(connection, { signIn: request })).signIn, request };
}

/**
 * A pairing request with an invitation, by hand.
 *
 * @param {any} providerNode
 * @param {string} uri
 * @param {{ consumerPeerId: string, key?: any, label?: string, didProof?: any, signIn?: boolean, more?: any }} options
 */
export async function invitationRequest(
	providerNode,
	uri,
	{ consumerPeerId, key, label = 'Belege (Test)', didProof, signIn = true, more = {} }
) {
	const inv = parseInvitation(uri);
	const transcript = invitationTranscript({
		extensionId: 'invoice',
		invitationId: inv.invitationId,
		providerPeerId: providerNode.peerId.toString(),
		consumerPeerId,
		scopes: inv.scopes,
		did: key?.did ?? ''
	});
	const hash = await transcriptHash(transcript);
	return {
		transcript,
		pair: {
			extensionId: 'invoice',
			invitationId: inv.invitationId,
			scopes: inv.scopes,
			proof: await pairingProof(inv.secret, transcript),
			label,
			did: key?.did ?? '',
			didProof: didProof ? await didProof(hash) : key ? await key.assert(hash) : undefined,
			timestamp: BigInt(Date.now()),
			signIn,
			...more
		}
	};
}

/**
 * Step 1 of an in-band pairing by hand, and the request of step 2 that goes with it.
 *
 * @param {(pair: any) => Promise<any>} ask sends a PairRequest, gives its answer
 * @param {{ providerPeerId: string, consumerPeerId: string, key?: any, scopes?: string[], label?: string, signIn?: boolean, covers?: boolean, nonceC?: Uint8Array }} options
 *   `signIn`: as sent; `covers`: the commitment covers the DID, as at a provider that offers sign-in
 * @returns {Promise<{ first: any, reveal: any, transcript: Uint8Array, sas: string }>} `reveal` is
 *   null when step 1 was refused
 */
export async function inBandByHand(
	ask,
	{
		providerPeerId,
		consumerPeerId,
		key,
		scopes = [READ],
		label = 'Belege (Test)',
		signIn = true,
		covers = signIn,
		nonceC = randomBytes(32),
		extensionId = 'invoice'
	}
) {
	const did = key?.did ?? '';
	const common = { extensionId, scopes, label, signIn };
	const first = await ask({
		...common,
		commitment: await inBandCommitment({ nonceC, did, signIn: covers }),
		timestamp: BigInt(Date.now())
	});
	if (first.status !== 'PENDING') {
		return { first, reveal: null, transcript: new Uint8Array(), sas: '' };
	}
	const transcript = inBandTranscript({
		extensionId,
		pairingId: first.pairingId,
		providerPeerId,
		consumerPeerId,
		scopes,
		did,
		nonceC,
		nonceP: first.nonce
	});
	const hash = await transcriptHash(transcript);
	return {
		first,
		transcript,
		sas: shortAuthString(hash),
		reveal: {
			...common,
			pairingId: first.pairingId,
			nonce: nonceC,
			did,
			didProof: key ? await key.assert(hash) : undefined,
			timestamp: BigInt(Date.now())
		}
	};
}

/** The grant of a stored record or a GRANTED, as the hand-made client needs it. @param {any} g */
export const held = (g) => ({
	grantId: g.grantId,
	secret: g.grantSecret ?? fromHex(g.secretHex)
});
