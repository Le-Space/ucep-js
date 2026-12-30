// SPDX-License-Identifier: MIT
// Signing in through a circuit relay (ucep-auth.md §6.3, §6.4), as two
// browsers do: three real libp2p nodes over WebSockets on this machine, on
// ports the system gives. Consumer and provider meet over relayed, limited
// connections first and over a direct one later. All data made up.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createLibp2p } from 'libp2p';
import { webSockets } from '@libp2p/websockets';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { identify, identifyPush } from '@libp2p/identify';
import { circuitRelayServer, circuitRelayTransport } from '@libp2p/circuit-relay-v2';
import { multiaddr } from '@multiformats/multiaddr';

import { createConsumer, createProvider, memoryStore } from '../src/index.js';
import { MANIFEST, READ, passkey, until } from './helpers/sign-in.js';

const base = () => ({
	connectionEncrypters: [noise()],
	streamMuxers: [yamux()],
	// 127.0.0.1 is a private address, which libp2p does not dial by default.
	connectionGater: { denyDialMultiaddr: () => false }
});

/** @type {any} */ let relay;
/** @type {any} */ let providerNode;
/** @type {any} */ let consumerNode;
/** @type {any} */ let provider;
/** @type {any} */ let consumer;
/** @type {any} */ let key;
/** @type {string} */ let through;
const grants = memoryStore();

before(async () => {
	relay = await createLibp2p({
		...base(),
		addresses: { listen: ['/ip4/127.0.0.1/tcp/0/ws'] },
		transports: [webSockets()],
		services: { identify: identify(), relay: circuitRelayServer() }
	});
	const relayAddr = relay.getMultiaddrs()[0].toString();
	providerNode = await createLibp2p({
		...base(),
		addresses: { listen: [`${relayAddr}/p2p-circuit`] },
		transports: [webSockets(), circuitRelayTransport()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
	await until(() =>
		providerNode
			.getMultiaddrs()
			.some((/** @type {any} */ a) => a.toString().includes('/p2p-circuit'))
	);
	through = `${relayAddr}/p2p-circuit/p2p/${providerNode.peerId}`;
	provider = createProvider({
		libp2p: providerNode,
		manifest: MANIFEST,
		signIn: true,
		commands: {
			status: {
				scope: READ,
				handler: () => ({ state: 'created' })
			}
		}
	});
	await provider.start();
	consumerNode = await createLibp2p({
		...base(),
		// So that a direct connection can come up later, from the provider's side.
		addresses: { listen: ['/ip4/127.0.0.1/tcp/0/ws'] },
		transports: [webSockets(), circuitRelayTransport()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
	key = await passkey();
	consumer = createConsumer({
		libp2p: consumerNode,
		label: 'Belege (Test)',
		did: key.did,
		signDid: (hash) => key.assert(hash),
		signStatement: (hash) => key.assert(hash),
		signInPauseMs: 10,
		store: { grants }
	});
	await consumer.start();
});

after(async () => {
	await Promise.all([consumerNode?.stop(), providerNode?.stop(), relay?.stop()]);
});

describe('signing in through a relay', () => {
	const peer = () => providerNode.peerId.toString();
	const open = () => consumerNode.getConnections(providerNode.peerId);

	test('pair and call over a relayed connection, which signs in once', async () => {
		const { uri } = await provider.createInvitation({ scopes: [READ], addrs: [through] });
		await consumer.pairWithInvitation(uri);
		for (let i = 0; i < 6; i++) {
			assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		}
		assert.ok(
			open().every((/** @type {any} */ c) => c.limits),
			'only relayed connections'
		);
		assert.ok(consumer.sessions().every((/** @type {any} */ x) => x.limited));
		assert.equal(provider.sessions().length, consumer.sessions().length);
		assert.equal(key.prompts, 2);
	});

	test('a new relayed connection signs in again, with the same statement', async () => {
		await consumerNode.hangUp(providerNode.peerId);
		await until(() => provider.sessions().length === 0);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.ok(open()[0].limits);
		assert.equal(provider.sessions().length, 1);
		assert.equal(key.prompts, 2);
	});

	test('a direct connection beside it signs in for itself, and carries the calls from then on', async () => {
		const incoming = await providerNode.dial(consumerNode.getMultiaddrs()[0]);
		assert.equal(incoming.limits, undefined);
		const direct = () => open().find((/** @type {any} */ c) => !c.limits);
		await until(() => Boolean(direct()));
		assert.ok(open().length >= 2, 'the relayed one is still open');
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		const onDirect = () => consumer.sessions().filter((/** @type {any} */ x) => !x.limited);
		assert.equal(onDirect().length, 1);
		// The direct one goes; the relayed one that is left still has its session, or gets one.
		await direct().close();
		await until(() => !direct() && onDirect().length === 0);
		assert.deepEqual(await consumer.call(peer(), 'invoice', 'status'), { state: 'created' });
		assert.equal(key.prompts, 2);
	});

	test('what the provider says of itself stays proved, whichever answer comes last', async () => {
		await consumer.stop();
		await consumerNode.hangUp(providerNode.peerId);
		await until(() => open().length === 0);
		// The same app after a reload: it holds the grant and knows nothing of the provider. Its
		// look at a peer met for the first time goes over the relayed connection, which proved
		// nothing, and is slow. The call meanwhile takes the direct one that came up beside it.
		const relayed = await consumerNode.dial(multiaddr(through));
		let answered = false;
		/** @type {any} */ let look;
		const slowly = bound(relayed, {
			newStream: async (/** @type {any} */ ...args) => {
				await until(() => answered);
				look = await relayed.newStream(...args);
				return look;
			}
		});
		const again = createConsumer({
			libp2p: bound(consumerNode, {
				getConnections: (/** @type {any} */ id) =>
					consumerNode
						.getConnections(id)
						.map((/** @type {any} */ c) => (c === relayed ? slowly : c))
			}),
			did: key.did,
			signDid: (hash) => key.assert(hash),
			signStatement: (hash) => key.assert(hash),
			signInPauseMs: 10,
			store: { grants }
		});
		const said = async () => {
			const [{ manifest, manifestProved }] = await again.catalogue();
			return { name: manifest?.name, manifestProved };
		};
		await again.start();
		await providerNode.dial(consumerNode.getMultiaddrs()[0]);
		await until(() => open().some((/** @type {any} */ c) => !c.limits));
		await again.call(peer(), 'invoice', 'status');
		const proved = { name: MANIFEST.name, manifestProved: true };
		assert.deepEqual(await said(), proved);
		assert.equal(look, undefined, 'the look is still on its way');
		answered = true;
		await until(() => look?.status === 'closed');
		await new Promise((r) => setTimeout(r, 50)); // what the answer changes comes right after
		assert.deepEqual(await said(), proved);
		await again.stop();
	});
});

/** An object with some of its members replaced. @param {any} target @param {any} instead */
const bound = (target, instead) =>
	new Proxy(target, {
		get(_, name) {
			if (name in instead) return instead[name];
			const value = Reflect.get(target, name);
			return typeof value === 'function' ? value.bind(target) : value;
		}
	});
