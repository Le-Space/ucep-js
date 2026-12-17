// SPDX-License-Identifier: MIT
// What an extension like `contacts` needs from the library: an error that says more than its code
// (`data` with `{ field, reason, retryAfterMs }`), and a provider that refuses a pairing binding no
// DID with DID_REQUIRED (ucep-auth.md §9), in both modes, at the step the spec gives.
// All data made up.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createLibp2p } from 'libp2p';
import { memory } from '@libp2p/memory';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { identify, identifyPush } from '@libp2p/identify';

import { UcepError, createConsumer, createProvider, parseInvitation } from '../src/index.js';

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

/** A fresh Ed25519 did:key and a signer for it. */
async function didKey() {
	const subtle = globalThis.crypto.subtle;
	const keys = /** @type {CryptoKeyPair} */ (
		await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
	);
	const pub = new Uint8Array(await subtle.exportKey('raw', keys.publicKey));
	const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
	let n = 0n;
	for (const b of [0xed, 0x01, ...pub]) n = (n << 8n) | BigInt(b);
	let enc = '';
	while (n > 0n) {
		enc = B58[Number(n % 58n)] + enc;
		n /= 58n;
	}
	return {
		did: `did:key:z${enc}`,
		/** @param {Uint8Array} hash */
		signDid: async (hash) => ({
			format: /** @type {const} */ ('RAW'),
			signature: new Uint8Array(await subtle.sign('Ed25519', keys.privateKey, hash))
		})
	};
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

describe('error data and a required DID', () => {
	/** @type {any[]} */ const nodes = [];
	/** @type {any} */ let providerNode;
	/** @type {any} */ let consumerNode;
	/** @type {any} */ let otherNode;
	/** @type {ReturnType<typeof createProvider>} */ let provider;
	/** @type {ReturnType<typeof createConsumer>} */ let withDid;
	/** @type {ReturnType<typeof createConsumer>} */ let withoutDid;
	let pendingRuns = 0;
	/** @type {any[]} */ const pendings = [];

	before(async () => {
		providerNode = await node('provider');
		consumerNode = await node('consumer');
		otherNode = await node('other');
		nodes.push(providerNode, consumerNode, otherNode);
		provider = createProvider({
			libp2p: providerNode,
			manifest: MANIFEST,
			confirmInvitations: true,
			requireDid: true,
			commands: {
				get: {
					scope: SCOPE,
					handler: ({ argsJson }) => {
						if (argsJson?.ref !== 'k2v8d3f1q9') {
							throw new UcepError('INVALID_ARGUMENTS', 'ref: unknown-card', {
								data: { field: 'ref', reason: 'unknown-card' }
							});
						}
						return { ref: 'k2v8d3f1q9', name: 'Erika Mustermann' };
					}
				},
				// Idempotent, and fails with data: such an answer is not kept, a retry runs again.
				link: {
					scope: SCOPE,
					idempotent: true,
					handler: () => {
						pendingRuns += 1;
						throw new UcepError('UNAVAILABLE', 'template-pending', {
							data: { reason: 'template-pending', retryAfterMs: 2000 }
						});
					}
				},
				huge: {
					scope: SCOPE,
					handler: () => {
						throw new UcepError('INVALID_ARGUMENTS', 'too much to say', {
							data: { note: 'x'.repeat(1100 * 1024) } // over the 1 MiB of a direct connection
						});
					}
				},
				cyclic: {
					scope: SCOPE,
					handler: () => {
						/** @type {any} */ const data = {};
						data.self = data;
						throw new UcepError('INVALID_ARGUMENTS', 'cyclic', { data });
					}
				}
			}
		});
		provider.events.addEventListener('pairing:pending', (e) =>
			pendings.push(/** @type {CustomEvent} */ (e).detail)
		);
		await provider.start();
		const key = await didKey();
		withDid = createConsumer({
			libp2p: consumerNode,
			label: 'Invoices (Test)',
			did: key.did,
			signDid: key.signDid
		});
		withoutDid = createConsumer({ libp2p: otherNode, label: 'No DID (Test)' });
		await withDid.start();
		await withoutDid.start();
		await consumerNode.dial(providerNode.getMultiaddrs());
		await otherNode.dial(providerNode.getMultiaddrs());
	});

	after(async () => {
		await Promise.all([provider.stop(), withDid.stop(), withoutDid.stop()]);
		await Promise.all(nodes.map((n) => n.stop()));
	});

	const providerId = () => providerNode.peerId.toString();

	test('an invitation pairing without a DID is refused with DID_REQUIRED, and asks nobody', async () => {
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		await assert.rejects(withoutDid.pairWithInvitation(uri), (e) => isCode(e, 'DID_REQUIRED'));
		assert.equal(pendings.length, 0);
		assert.equal((await provider.grants()).length, 0);
	});

	test('a wrong proof is told before a missing DID (ucep-auth.md §5.1: proof, then DID)', async () => {
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		const wrong = uri.replace(/([?&]s=)[^&]+/, (_, k) => k + 'A'.repeat(43));
		assert.notEqual(wrong, uri);
		assert.ok(parseInvitation(wrong));
		await assert.rejects(withoutDid.pairWithInvitation(wrong), (e) =>
			isCode(e, 'PAIRING_PROOF_INVALID')
		);
	});

	test('in-band without a DID: DID_REQUIRED after the reveal, and the pairing is dropped', async () => {
		provider.openPairingWindow(60_000);
		await assert.rejects(
			withoutDid.pairInBand(providerId(), 'cards', {
				scopes: [SCOPE],
				onCode: () => {},
				timeoutMs: 10_000
			}),
			(e) => isCode(e, 'DID_REQUIRED')
		);
		assert.equal(pendings.length, 0);
		provider.closePairingWindow();
	});

	test('with a DID the pairing asks the human, who sees the DID, and is granted', async () => {
		const { uri } = await provider.createInvitation({ scopes: [SCOPE] });
		/** @type {string | undefined} */ let code;
		const pairing = withDid.pairWithInvitation(uri, { onCode: (sas) => (code = sas) });
		const end = Date.now() + 5000;
		while (!pendings.length && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
		const [shown] = pendings;
		assert.match(shown.did, /^did:key:z/);
		await provider.approve(shown.id, { code: shown.sas });
		const granted = await pairing;
		assert.deepEqual(granted.scopes, [SCOPE]);
		assert.equal(code, shown.sas);
		assert.equal((await provider.grants())[0].did, shown.did);
	});

	test('a handler error carries its data to the consumer', async () => {
		assert.deepEqual(await withDid.call(providerId(), 'cards', 'get', { ref: 'k2v8d3f1q9' }), {
			ref: 'k2v8d3f1q9',
			name: 'Erika Mustermann'
		});
		await assert.rejects(withDid.call(providerId(), 'cards', 'get', { ref: 'p7c0x4m2n5' }), (e) => {
			assert.ok(isCode(e, 'INVALID_ARGUMENTS'));
			assert.deepEqual(/** @type {any} */ (e).data, { field: 'ref', reason: 'unknown-card' });
			assert.equal(/** @type {any} */ (e).message, 'ref: unknown-card');
			return true;
		});
	});

	test('an idempotent command that failed is not kept: the same requestId runs again', async () => {
		for (let i = 0; i < 2; i++) {
			await assert.rejects(
				withDid.call(providerId(), 'cards', 'link', {}, { requestId: 'same-request' }),
				(e) => {
					assert.ok(isCode(e, 'UNAVAILABLE'));
					assert.deepEqual(/** @type {any} */ (e).data, {
						reason: 'template-pending',
						retryAfterMs: 2000
					});
					return true;
				}
			);
		}
		assert.equal(pendingRuns, 2);
	});

	test('data too large for the answer, or no JSON, is dropped: the code still arrives', async () => {
		for (const command of ['huge', 'cyclic']) {
			await assert.rejects(withDid.call(providerId(), 'cards', command, {}), (e) => {
				assert.ok(isCode(e, 'INVALID_ARGUMENTS'), String(e));
				assert.ok(/** @type {any} */ (e).data === undefined, `${command}: data arrived`);
				return true;
			});
		}
	});

	test('an error without data has none on the consumer', async () => {
		await assert.rejects(withoutDid.call(providerId(), 'cards', 'get', {}), (e) => {
			assert.ok(isCode(e, 'PAIRING_REQUIRED'));
			assert.equal(/** @type {any} */ (e).data, undefined);
			return true;
		});
	});
});
