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

import { createConsumer, createProvider } from '../src/index.js';
import { MANIFEST, READ, UP, passkey, until } from './helpers/sign-in.js';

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
		signDid: (hash) => key.assert(hash, UP),
		signStatement: (hash) => key.assert(hash),
		signInPauseMs: 10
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
});
