// SPDX-License-Identifier: MIT
// One P-256 key, two spellings of its did:key: a passkey provider may write the uncompressed point
// (multicodec 0x1200, then 0x04 ‖ x ‖ y), the did:key spec and the provider use the compressed one.
// The consumer binds the compressed spelling, so an app can pass the passkey's DID as it is; the
// provider stays as strict as before. A DID no provider could verify is refused before anything
// is sent. All data made up.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createLibp2p } from 'libp2p';
import { memory } from '@libp2p/memory';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { identify, identifyPush } from '@libp2p/identify';

import { concat, sha256, toBase64url, utf8 } from '../src/crypto.js';
import { UcepError, createConsumer, createProvider } from '../src/index.js';

const subtle = globalThis.crypto.subtle;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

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

/**
 * A P-256 key, both spellings of its did:key, and two signers: RAW, and a passkey assertion.
 */
async function p256Key() {
	const keys = /** @type {CryptoKeyPair} */ (
		await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
	);
	const raw = new Uint8Array(await subtle.exportKey('raw', keys.publicKey)); // 0x04 ‖ x ‖ y
	const compressed = concat(Uint8Array.of(2 + (raw[64] & 1)), raw.slice(1, 33));
	const sign = async (/** @type {Uint8Array} */ data) =>
		new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, data));
	return {
		point: raw,
		compressed,
		short: `did:key:z${base58btc(concat(Uint8Array.of(0x80, 0x24), compressed))}`,
		long: `did:key:z${base58btc(concat(Uint8Array.of(0x80, 0x24), raw))}`,
		/** @param {Uint8Array} hash */
		raw: async (hash) => ({ format: /** @type {const} */ ('RAW'), signature: await sign(hash) }),
		/** @param {Uint8Array} hash */
		passkey: async (hash) => {
			const authenticatorData = concat(new Uint8Array(32), Uint8Array.of(0x05), new Uint8Array(4));
			const clientDataJSON = utf8(
				JSON.stringify({
					type: 'webauthn.get',
					challenge: toBase64url(hash),
					origin: 'https://app.example.org'
				})
			);
			const signed = concat(authenticatorData, await sha256(clientDataJSON));
			return {
				format: /** @type {const} */ ('WEBAUTHN'),
				signature: rawToDer(await sign(signed)),
				authenticatorData,
				clientDataJSON
			};
		}
	};
}

/** @param {string} name */
async function node(name) {
	return createLibp2p({
		addresses: { listen: [`/memory/${name}-${Math.random().toString(36).slice(2)}`] },
		transports: [memory()],
		connectionEncrypters: [noise()],
		streamMuxers: [yamux()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
}

const SCOPE = 'cards:card:read';
const MANIFEST = {
	id: 'cards',
	name: 'Cards (Test)',
	version: '0.1.0',
	scopes: [{ name: SCOPE, description: 'Read cards' }]
};

/** @param {unknown} e @param {string} code */
const isCode = (e, code) => e instanceof UcepError && e.code === code;

describe('a P-256 did:key in either spelling', () => {
	/** @type {any[]} */ const nodes = [];
	/** @type {any[]} */ const consumers = [];
	/** @type {any} */ let providerNode;
	/** @type {ReturnType<typeof createProvider>} */ let provider;
	/** @type {any[]} */ const pendings = [];

	before(async () => {
		providerNode = await node('provider');
		nodes.push(providerNode);
		provider = createProvider({
			libp2p: providerNode,
			manifest: MANIFEST,
			requireDid: true,
			commands: { get: { scope: SCOPE, handler: () => ({ name: 'Erika Mustermann' }) } }
		});
		provider.events.addEventListener('pairing:pending', (e) =>
			pendings.push(/** @type {CustomEvent} */ (e).detail)
		);
		await provider.start();
	});

	after(async () => {
		await Promise.all([provider.stop(), ...consumers.map((c) => c.stop())]);
		await Promise.all(nodes.map((n) => n.stop()));
	});

	/** A consumer on a node of its own, connected to the provider. @param {object} init */
	async function consumer(init) {
		const n = await node('consumer');
		nodes.push(n);
		const c = createConsumer({ libp2p: n, label: 'Cards app (Test)', ...init });
		consumers.push(c);
		await c.start();
		await n.dial(providerNode.getMultiaddrs());
		await c.addProvider(providerNode.peerId.toString()); // in the catalogue, for in-band
		return { c, peer: n.peerId.toString() };
	}

	const providerId = () => providerNode.peerId.toString();
	/** @param {string} peer */
	const grantOf = async (peer) => (await provider.grants()).find((g) => g.consumerPeerId === peer);

	/**
	 * In-band: `c` asks, the provider's human approves with the code; returns what the human saw.
	 * Waits only for this peer's request, and fails as soon as the pairing does.
	 *
	 * @param {{ c: ReturnType<typeof createConsumer>, peer: string }} who
	 */
	async function pairInBandApproved({ c, peer }) {
		provider.openPairingWindow(60_000);
		try {
			const pairing = c.pairInBand(providerId(), 'cards', { scopes: [SCOPE], onCode: () => {} });
			const asked = (async () => {
				const end = Date.now() + 5000;
				let at = -1;
				while ((at = pendings.findIndex((p) => p.peerId === peer)) < 0 && Date.now() < end) {
					await new Promise((r) => setTimeout(r, 20));
				}
				assert.ok(at >= 0, 'the provider is asked');
				return pendings.splice(at, 1)[0];
			})();
			const shown = await Promise.race([
				asked,
				pairing.then(() => assert.fail('granted without being asked'))
			]);
			await provider.approve(shown.id, { code: shown.sas });
			await pairing;
			return shown;
		} finally {
			provider.closePairingWindow();
		}
	}

	test('the long spelling pairs with an invitation, bound in the short one', async () => {
		const key = await p256Key();
		const { c, peer } = await consumer({ did: key.long, signDid: key.raw });
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		const granted = await c.pairWithInvitation(uri);
		assert.deepEqual(granted.scopes, [SCOPE]);
		assert.equal((await grantOf(peer))?.did, key.short);
		assert.deepEqual(await c.call(providerId(), 'cards', 'get', {}), { name: 'Erika Mustermann' });
	});

	test('the long spelling pairs in-band with a passkey assertion; the human sees the short one', async () => {
		const key = await p256Key();
		const who = await consumer({ did: key.long, signDid: key.passkey });
		const shown = await pairInBandApproved(who);
		assert.equal(shown.did, key.short);
		assert.equal((await grantOf(who.peer))?.did, key.short);
	});

	test('the short spelling still pairs, in both modes', async () => {
		const key = await p256Key();
		const first = await consumer({ did: key.short, signDid: key.raw });
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		await first.c.pairWithInvitation(uri);
		assert.equal((await grantOf(first.peer))?.did, key.short);

		const second = await consumer({ did: key.short, signDid: key.passkey });
		assert.equal((await pairInBandApproved(second)).did, key.short);
		assert.equal((await grantOf(second.peer))?.did, key.short);
	});

	test('a DID no provider could verify is refused before anything is sent', async () => {
		const key = await p256Key();
		/** @param {Uint8Array} bytes */
		const didOf = (bytes) => `did:key:z${base58btc(bytes)}`;
		const offCurve = key.point.slice();
		offCurve[64] ^= 1; // the last byte of y: no longer a point on P-256
		const refused = [
			didOf(concat(Uint8Array.of(0x80, 0x24), offCurve)), // long, but not a P-256 point
			didOf(concat(Uint8Array.of(0xe7, 0x01), key.compressed)), // secp256k1, not P-256
			key.short.slice(0, -4), // cut short
			'did:web:example.org'
		];
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		for (const did of refused) {
			const { c } = await consumer({ did, signDid: key.raw });
			await assert.rejects(c.pairWithInvitation(uri), (e) => isCode(e, 'DID_SIGNATURE_INVALID'));
			provider.openPairingWindow(60_000);
			await assert.rejects(
				c.pairInBand(providerId(), 'cards', { scopes: [SCOPE], onCode: () => {} }),
				(e) => isCode(e, 'DID_SIGNATURE_INVALID')
			);
			provider.closePairingWindow();
		}
		assert.equal(pendings.length, 0, 'nobody was asked');
		// nothing reached the provider: the invitation is still open
		const { c, peer } = await consumer({ did: key.long, signDid: key.raw });
		await c.pairWithInvitation(uri);
		assert.equal((await grantOf(peer))?.did, key.short);
	});
});
