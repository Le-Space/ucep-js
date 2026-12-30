// SPDX-License-Identifier: MIT
// A direct connection is tried beside the calls, never before them. Between
// two browsers the direct way is WebRTC, arranged through the relay: it takes
// seconds, and where it does not come up, libp2p tries every WebRTC address
// for six seconds before it gets to a relayed one. A call must not wait for
// that. Real libp2p nodes over WebSockets on this machine; only the WebRTC
// transport is a stand-in, which stalls or connects as a test asks.

import { after, afterEach, before, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createLibp2p } from 'libp2p';
import { transportSymbol } from '@libp2p/interface';
import { webSockets } from '@libp2p/websockets';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { identify, identifyPush } from '@libp2p/identify';
import { circuitRelayServer, circuitRelayTransport } from '@libp2p/circuit-relay-v2';
import { multiaddr } from '@multiformats/multiaddr';

import { createConsumer, createProvider } from '../src/index.js';
import { UP, passkey } from './helpers/sign-in.js';

const base = () => ({
	connectionEncrypters: [noise()],
	streamMuxers: [yamux()],
	// 127.0.0.1 is a private address, which libp2p does not dial by default.
	connectionGater: { denyDialMultiaddr: () => false },
	// A new consumer for every test, all from this address: more than the five
	// connections a second libp2p takes from one.
	connectionManager: { inboundConnectionThreshold: 100 }
});

const MEBIBYTE = 1024 * 1024;

/** Far below the six seconds libp2p gives one stalled address. */
const AT_ONCE = 2_000;

/** @type {any} */ let relay;
/** @type {any} */ let providerNode;
/** @type {any} */ let provider;
/** @type {any} */ let signed;
/** @type {any} */ let consumerNode;
/** @type {any} */ let consumer;
/** @type {string} */ let relayAddr;
/** @type {string} */ let through;
/** @type {string} */ let peer;
let clock = Date.now();

/** What the stand-in for WebRTC does, and what it was asked. */
const webrtc = {
	/** @type {'refuse' | 'stall' | 'connect'} */
	way: 'refuse',
	/** @type {string[]} */
	dials: [],
	stopped: 0,
	/** @type {any} */
	target: null
};

const isWebRTC = (/** @type {any} */ ma) =>
	ma.getComponents().some((/** @type {any} */ c) => c.name === 'webrtc');

/** Dials WebRTC addresses only, as `@libp2p/webrtc` does. */
const standIn = () => (/** @type {any} */ components) => {
	const ws = webSockets()(components);
	return {
		[transportSymbol]: true,
		[Symbol.toStringTag]: 'webrtc-stand-in',
		dial: async (/** @type {any} */ ma, /** @type {any} */ options) => {
			webrtc.dials.push(ma.toString());
			if (webrtc.way === 'refuse') throw new Error('no WebRTC here');
			if (webrtc.way === 'connect') {
				await new Promise((resolve) => setTimeout(resolve, 300));
				return ws.dial(webrtc.target, options);
			}
			return new Promise((_, reject) => {
				options.signal.addEventListener('abort', () => {
					webrtc.stopped++;
					reject(options.signal.reason);
				});
			});
		},
		createListener: () => {
			throw new Error('dials only');
		},
		listenFilter: () => [],
		dialFilter: (/** @type {any[]} */ mas) => mas.filter(isWebRTC)
	};
};

/** @param {() => boolean | Promise<boolean>} met */
async function until(met) {
	for (let i = 0; i < 250; i++) {
		if (await met()) return;
		await new Promise((resolve) => setTimeout(resolve, 20));
	}
	assert.fail('did not happen in 5 s');
}

/** @template T @param {() => Promise<T>} run @returns {Promise<{ answer: T, ms: number }>} */
async function timed(run) {
	const from = performance.now();
	const answer = await run();
	return { answer, ms: performance.now() - from };
}

const connections = () => consumerNode.getConnections(providerNode.peerId);
const knowsWebRTC = async () => {
	const known = await consumerNode.peerStore.get(providerNode.peerId).catch(() => null);
	return Boolean(known?.addresses.some((/** @type {any} */ a) => isWebRTC(a.multiaddr)));
};
const help = () => consumer.call(peer, 'invoice', 'help', {});

before(async () => {
	relay = await createLibp2p({
		...base(),
		addresses: { listen: ['/ip4/127.0.0.1/tcp/0/ws'] },
		transports: [webSockets()],
		services: { identify: identify(), relay: circuitRelayServer() }
	});
	relayAddr = relay.getMultiaddrs()[0].toString();
	// As a browser announces itself: through the relay, plain and for WebRTC.
	// Its own WebSocket address, which a browser has not, is only for the stand-in.
	providerNode = await createLibp2p({
		...base(),
		addresses: {
			listen: ['/ip4/127.0.0.1/tcp/0/ws', `${relayAddr}/p2p-circuit`],
			announceFilter: (/** @type {any[]} */ mas) => {
				const relayed = mas.filter((ma) => ma.toString().includes('/p2p-circuit'));
				return [...relayed, ...relayed.map((ma) => forWebRTC(ma))];
			}
		},
		transports: [webSockets(), circuitRelayTransport()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
	peer = providerNode.peerId.toString();
	through = `${relayAddr}/p2p-circuit/p2p/${peer}`;
	await until(() => providerNode.getMultiaddrs().some((/** @type {any} */ ma) => isWebRTC(ma)));
	webrtc.target = multiaddr(
		`${providerNode.components.transportManager
			.getAddrs()
			.map(String)
			.find((/** @type {string} */ a) => !a.includes('/p2p-circuit'))
			?.replace(/\/p2p\/.*$/, '')}/p2p/${peer}`
	);
	provider = createProvider({
		libp2p: providerNode,
		manifest: { id: 'invoice', name: 'Rechnungen', version: '0.1.0' },
		commands: {
			help: { handler: () => ({ ok: true }) },
			measure: { handler: ({ argsJson }) => ({ length: argsJson.text.length }) }
		},
		limits: { request: MEBIBYTE }
	});
	await provider.start();
	signed = createProvider({
		libp2p: providerNode,
		manifest: {
			id: 'signed',
			name: 'Rechnungen',
			version: '0.1.0',
			scopes: [{ name: 'signed:text:measure', description: 'Measure a text' }]
		},
		signIn: true,
		commands: {
			measure: {
				scope: 'signed:text:measure',
				handler: ({ argsJson }) => ({ length: argsJson.text.length })
			}
		},
		limits: { request: MEBIBYTE }
	});
	await signed.start();
});

/** `…/p2p-circuit/p2p/<peer>` → `…/p2p-circuit/webrtc/p2p/<peer>` @param {any} ma */
function forWebRTC(ma) {
	return multiaddr(ma.toString().replace('/p2p-circuit', '/p2p-circuit/webrtc'));
}

beforeEach(async () => {
	webrtc.way = 'refuse';
	consumerNode = await createLibp2p({
		...base(),
		transports: [webSockets(), circuitRelayTransport(), standIn()],
		services: { identify: identify(), identifyPush: identifyPush() }
	});
	await consumerNode.dial(multiaddr(relayAddr));
	consumer = createConsumer({
		libp2p: consumerNode,
		label: 'Belege',
		now: () => clock,
		limits: { request: MEBIBYTE }
	});
	await consumer.start();
	const found = await consumer.addProvider(through);
	assert.equal(found.reachable, true);
	// The first try, on connecting, is over before a test begins.
	await until(knowsWebRTC);
	clock += 61_000;
	webrtc.dials = [];
	await help();
	await until(() => webrtc.dials.length > 0 && consumerNode.getDialQueue().length === 0);
	Object.assign(webrtc, { way: 'stall', dials: [], stopped: 0 });
});

afterEach(async () => {
	await consumer.stop();
	await consumerNode.stop();
});

after(async () => {
	await Promise.all([providerNode?.stop(), relay?.stop()]);
});

describe('a direct connection is tried beside the calls', () => {
	test('a call goes over the open relayed connection while WebRTC stalls', async () => {
		clock += 61_000;
		const { answer, ms } = await timed(help);
		assert.deepEqual(answer, { ok: true });
		assert.ok(ms < AT_ONCE, `answered after ${Math.round(ms)} ms`);
		await until(() => webrtc.dials.length === 1);
		assert.equal(connections().length, 1);
		assert.ok(connections()[0].limits, 'over the relayed connection');
	});

	test('so does looking for the provider', async () => {
		clock += 61_000;
		const { answer, ms } = await timed(() => consumer.addProvider(peer));
		assert.equal(answer.reachable, true);
		assert.ok(ms < AT_ONCE, `found after ${Math.round(ms)} ms`);
	});

	test('it is tried once a minute, however many calls there are', async () => {
		clock += 61_000;
		for (let i = 0; i < 4; i++) await help();
		await until(() => webrtc.dials.length === 1);
		webrtc.way = 'refuse';
		clock += 30_000;
		await help();
		assert.equal(webrtc.dials.length, 1);
	});

	test('when it comes up, the next call goes over it', async () => {
		webrtc.way = 'connect';
		clock += 61_000;
		await help();
		await until(() => connections().some((/** @type {any} */ c) => c.limits == null));
		const direct = connections().find((/** @type {any} */ c) => c.limits == null);
		const newStream = direct.newStream.bind(direct);
		let over = 0;
		direct.newStream = (/** @type {any[]} */ ...args) => {
			over++;
			return newStream(...args);
		};
		assert.deepEqual(await help(), { ok: true });
		assert.equal(over, 1, 'over the direct connection');
	});
});

describe('a request too large for the relayed connection', () => {
	const text = 'x'.repeat(200 * 1024);

	test('waits for the direct try, and goes over the direct connection', async () => {
		webrtc.way = 'connect';
		clock += 61_000;
		assert.deepEqual(await consumer.call(peer, 'invoice', 'measure', { text }), {
			length: text.length
		});
	});

	test('fails as before when no direct connection comes', async () => {
		webrtc.way = 'refuse';
		clock += 61_000;
		await assert.rejects(consumer.call(peer, 'invoice', 'measure', { text }), {
			code: 'TOO_LARGE'
		});
	});
});

describe('signed in to a grant', () => {
	/** @type {any} */ let member;
	let ahead = 0;
	const measure = (/** @type {number} */ length) =>
		member.call(peer, 'signed', 'measure', { text: 'x'.repeat(length) });

	beforeEach(async () => {
		const key = await passkey();
		ahead = 0;
		webrtc.way = 'refuse';
		member = createConsumer({
			libp2p: consumerNode,
			label: 'Belege',
			did: key.did,
			signDid: (hash) => key.assert(hash, UP),
			signStatement: (hash) => key.assert(hash),
			signInPauseMs: 10,
			now: () => Date.now() + ahead,
			limits: { request: MEBIBYTE }
		});
		await member.start();
		const { uri } = await signed.createInvitation({
			scopes: ['signed:text:measure'],
			addrs: [through]
		});
		await member.pairWithInvitation(uri);
		assert.deepEqual(await measure(5), { length: 5 });
		await until(() => consumerNode.getDialQueue().length === 0);
		// A minute on, a direct try is due again.
		ahead = 61_000;
		webrtc.dials = [];
	});

	afterEach(() => member.stop());

	test('a call does not wait for WebRTC', async () => {
		webrtc.way = 'stall';
		const { answer, ms } = await timed(() => measure(5));
		assert.deepEqual(answer, { length: 5 });
		assert.ok(ms < AT_ONCE, `answered after ${Math.round(ms)} ms`);
		await until(() => webrtc.dials.length === 1);
	});

	test('a request too large for the relayed connection signs in on the direct one', async () => {
		webrtc.way = 'connect';
		assert.deepEqual(await measure(200 * 1024), { length: 200 * 1024 });
		assert.ok(member.sessions().some((/** @type {any} */ x) => !x.limited));
	});

	test('and fails as before when no direct connection comes', async () => {
		await assert.rejects(measure(200 * 1024), { code: 'TOO_LARGE' });
	});
});

describe('no connection is open', () => {
	const hangUp = async () => {
		await Promise.all(connections().map((/** @type {any} */ c) => c.close()));
		await until(() => connections().length === 0);
	};

	test('a call takes the relayed address first, not WebRTC', async () => {
		await hangUp();
		clock += 61_000;
		const { answer, ms } = await timed(help);
		assert.deepEqual(answer, { ok: true });
		assert.ok(ms < AT_ONCE, `answered after ${Math.round(ms)} ms`);
		await until(() => webrtc.dials.length === 1);
	});

	test('a call does not wait for a direct try that is still running', async () => {
		clock += 61_000;
		await help();
		await until(() => webrtc.dials.length === 1);
		await hangUp();
		const { answer, ms } = await timed(help);
		assert.deepEqual(answer, { ok: true });
		assert.ok(ms < AT_ONCE, `answered after ${Math.round(ms)} ms`);
	});

	test('stop ends a direct try that is still running', async () => {
		clock += 61_000;
		await help();
		await until(() => webrtc.dials.length === 1);
		await consumer.stop();
		await until(() => webrtc.stopped === 1);
	});
});
