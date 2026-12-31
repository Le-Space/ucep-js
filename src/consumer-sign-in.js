// SPDX-License-Identifier: MIT
// The consumer's side of signing in (ucep-auth.md §6.3 to §6.5): the grants
// that have a secret, the proof that a peer is the provider of one, and the
// session of each connection.
//
// A PeerId in such a grant is an address, not an identity. The provider is
// whoever proves the grant, on every connection anew, and nothing of the
// extension is sent on a connection before that.

import { fromHex, randomBytes, constantTimeEqual } from './crypto.js';
import { TIMEOUTS, UcepError, errorCodeOf, isId } from './protocol.js';
import { STATEMENT_MARGIN_SECONDS, until } from './statements.js';
import {
	signInAsk,
	signInProofA,
	signInProofC,
	signInProofP,
	signInTranscript
} from './transcript.js';

/** How often a sign-in that broke off is started again (§6.3, RECOMMENDED: 3). */
const TRIES = 3;
/** A pending sign-in lasts 2 minutes at the provider; past this age a new one is begun. */
const PENDING_FRESH_MS = 60_000;
/** An address at which a grant was not proved for this long is dropped (§6.5, RECOMMENDED: 30 days). */
const ADDRESS_KEPT_MS = 30 * 24 * 3600 * 1000;
/** How often the record notes that an address still proves the grant: a store may be shared. */
const PROVED_NOTE_MS = 24 * 3600 * 1000;
/** Multiaddrs kept per address. */
const MAX_ADDRS = 6;
/**
 * The most a sign-in waits for the `retryAfterMs` it was given (§6.3). Both limits of a provider
 * count within one minute; a larger value counts as this one, since a peer that proved nothing must
 * not decide how long a consumer waits.
 */
const MAX_WAIT_MS = 60_000;

/**
 * A signal that ends with either.
 *
 * @param {AbortSignal | undefined} signal the caller's
 * @param {AbortSignal} limit
 */
export const both = (signal, limit) =>
	signal ? (AbortSignal.any?.([signal, limit]) ?? signal) : limit;

/**
 * @typedef {object} GrantAddress where a grant was proved (§6.5)
 * @property {string} peerId
 * @property {string[]} addrs multiaddrs, the last one that worked first
 * @property {number} provedAt ms, noted at most once a day
 * @property {number} failingSince ms, 0 while the grant is proved there
 */

/**
 * @typedef {object} SignInGrant a grant with a secret, as the app sees it
 * @property {true} signIn
 * @property {string} grantId
 * @property {string} extensionId
 * @property {string[]} scopes
 * @property {number} expiresAt ms, 0 = none
 * @property {string} did the DID it binds
 * @property {string} providerPeerId the address that proved it last: an address, not an identity
 * @property {string} pairedPeerId the PeerId it was paired at (§5.3)
 * @property {GrantAddress[]} addresses where it is tried
 * @property {string[]} formerPeerIds addresses that were dropped. Nothing is sent there: a call to
 *   one goes to the addresses there are
 * @property {number} createdAt ms
 */

/**
 * @typedef {SignInGrant & { secretHex: string }} StoredSignInGrant with the secret, 32 bytes as hex.
 *   The grant store should be encrypted, and may be shared by the devices of one user (§11, §11.1).
 *
 *   It holds two records for one grant: the grant, written once when it is made, and where it is
 *   proved (`addresses`, `formerPeerIds`, `providerPeerId`), which changes. A device that notes an
 *   address can so not bring back a grant that another device has just dropped.
 */

/**
 * @typedef {object} ConnectionState what one connection proved, for one extension
 * @property {Set<string>} proved the grants (grantId) whose provider proved itself on it
 * @property {{ grantId: string, signInId: string, transcript: Uint8Array, at: number } | null} pending
 * @property {{ grantId: string, endsAt: number } | null} session `endsAt`: Unix seconds
 * @property {Promise<unknown>} tail sign-ins on one connection run one after the other
 * @property {Set<Promise<unknown>>} using what is under way under the session. The provider takes the
 *   grant of the session there is when a request arrives, so another grant waits for these
 */

/**
 * @typedef {object} At a connection on which the provider of a grant proved itself
 * @property {StoredSignInGrant} grant
 * @property {string} peerId
 * @property {string} protocol
 * @property {import('@libp2p/interface').Connection} connection
 * @property {ConnectionState} state
 */

/** Nothing was sent: the stream or the connection could not be opened, so it may be tried again. */
export class NotSent extends Error {
	/** @param {unknown} cause */
	constructor(cause) {
		super('not sent', { cause });
		this.name = 'NotSent';
	}
}

/** @param {string} grantId the store key of a grant with a secret, which belongs to no PeerId */
export const signInGrantKey = (grantId) => `sign-in|${grantId}`;
/** @param {string} grantId the store key of where that grant is proved */
export const addressesKey = (grantId) => `sign-in-at|${grantId}`;

/** Whether a record of the grant store is one to sign in to: it holds a secret (§2.1). */
/** @param {any} g @returns {g is StoredSignInGrant} */
export const hasSecret = (g) =>
	typeof g?.secretHex === 'string' && /^[0-9a-f]{64}$/.test(g.secretHex);

/**
 * A grant as the app sees it: without its secret.
 *
 * @template {{ secretHex?: string }} G
 * @param {G} g
 * @returns {Omit<G, 'secretHex'>}
 */
export function shownGrant(g) {
	const { secretHex: _secret, ...rest } = g;
	return rest;
}

/** @param {unknown} b */
const is32 = (b) => b instanceof Uint8Array && b.length === 32;

/**
 * @param {object} init
 * @param {import('@libp2p/interface').Libp2p} init.libp2p
 * @param {import('./store.js').KeyValue<any>} init.grants
 * @param {ReturnType<typeof import('./statements.js').createStatements>} init.statements
 * @param {() => string} init.did the DID as pairings bind it
 * @param {(peerId: string, addrs: string[], signal: AbortSignal) => Promise<import('@libp2p/interface').Connection>} init.connect
 *   an open connection to a peer, or a new one
 * @param {(peerId: string, addrs: string[], extensionId: string, version: string | undefined) => Promise<string>} init.protocolAt
 *   the protocol of the extension at a peer; dials when the peer is not known yet
 * @param {(connection: import('@libp2p/interface').Connection, protocol: string, request: any, options: { signal?: AbortSignal }) => Promise<any>} init.send
 *   one request on this very connection; throws `NotSent` when no stream could be opened
 * @param {(type: string, detail: unknown) => void} init.emit
 * @param {number} init.pauseMs the first pause before a sign-in is started again; each next one is twice as long
 * @param {() => number} init.now
 */
export function createSignIn({
	libp2p,
	grants,
	statements,
	did,
	connect,
	protocolAt,
	send,
	emit,
	pauseMs,
	now
}) {
	/**
	 * Per connection and extension. A session belongs to one connection and never passes to
	 * another, so this hangs on the connection itself and goes with it.
	 */
	/** @type {WeakMap<import('@libp2p/interface').Connection, Map<string, ConnectionState>>} */
	const states = new WeakMap();
	/** Grants dropped on this run: a note still being written does not bring one back. */
	const dropped = new Set();

	/**
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {string} extensionId
	 */
	function stateOf(connection, extensionId) {
		let byExtension = states.get(connection);
		if (!byExtension) states.set(connection, (byExtension = new Map()));
		let state = byExtension.get(extensionId);
		if (!state) {
			state = {
				proved: new Set(),
				pending: null,
				session: null,
				tail: Promise.resolve(),
				using: new Set()
			};
			byExtension.set(extensionId, state);
		}
		return state;
	}

	/** One after the other on one connection: a provider keeps one pending sign-in for it. */
	/** @template T @param {ConnectionState} state @param {() => Promise<T>} fn @returns {Promise<T>} */
	function inTurn(state, fn) {
		const run = state.tail.then(fn, fn);
		state.tail = run.catch(() => {});
		return run;
	}

	/** @param {number} attempt @param {number} least ms */
	const pauseLength = (attempt, least) => Math.max(pauseMs * 2 ** attempt, least);

	/**
	 * The pause before a sign-in is started again: each next one is twice as long, and never shorter
	 * than the `retryAfterMs` the provider gave. It ends with the signal.
	 *
	 * @param {number} attempt from 0 @param {AbortSignal | undefined} signal @param {number} [least] ms
	 */
	async function pause(attempt, signal, least = 0) {
		signal?.throwIfAborted();
		/** @type {any} */ let timer;
		const over = new Promise((resolve) => {
			timer = setTimeout(resolve, pauseLength(attempt, least));
		});
		await until(over, signal).finally(() => clearTimeout(timer));
	}

	/** The `retryAfterMs` of an answer as far as it counts, in ms. @param {any} answer */
	const waitFor = (answer) => Math.min(Number(answer?.retryAfterMs ?? 0n), MAX_WAIT_MS);

	/**
	 * The grants with a secret that are for an extension at an address, the newest first. Read from
	 * the store each time: the user's other devices may share it (§11.1).
	 *
	 * @param {string} peerId
	 * @param {string} extensionId
	 * @param {string} [grantId] only this one
	 * @returns {Promise<StoredSignInGrant[]>} also those for which it was dropped as an address:
	 *   then nothing goes there, and the grant's other addresses are used
	 */
	async function heldFor(peerId, extensionId, grantId) {
		return (await all())
			.filter(
				(g) =>
					g.extensionId === extensionId &&
					(!grantId || g.grantId === grantId) &&
					(g.addresses.some((a) => a.peerId === peerId) || g.formerPeerIds.includes(peerId))
			)
			.sort((a, b) => b.createdAt - a.createdAt);
	}

	/** Every grant with a secret, with where it is proved. @returns {Promise<StoredSignInGrant[]>} */
	async function all() {
		const records = await grants.values();
		const at = new Map(records.map((r) => [r.addressesOf, r]));
		return records
			.filter((g) => hasSecret(g) && !dropped.has(g.grantId))
			.map((g) => together(g, at.get(g.grantId)));
	}

	/** @param {any} g the grant @param {any} at its other record @returns {StoredSignInGrant} */
	function together(g, at) {
		const { addressesOf: _of, ...where } = at ?? {};
		return {
			...g,
			// Not synced yet, or lost: where it was paired.
			providerPeerId: g.pairedPeerId,
			addresses: [{ peerId: g.pairedPeerId, addrs: [], provedAt: g.createdAt, failingSince: 0 }],
			formerPeerIds: [],
			...where
		};
	}

	/** @param {string} grantId @returns {Promise<StoredSignInGrant | null>} */
	async function held(grantId) {
		if (!isId(grantId) || dropped.has(grantId)) return null;
		const g = await grants.get(signInGrantKey(grantId));
		return hasSecret(g) ? together(g, await grants.get(addressesKey(grantId))) : null;
	}

	/** Keep a new grant. @param {StoredSignInGrant} g */
	async function add({ providerPeerId, addresses, formerPeerIds, ...g }) {
		await grants.set(addressesKey(g.grantId), {
			addressesOf: g.grantId,
			providerPeerId,
			addresses,
			formerPeerIds
		});
		await grants.set(signInGrantKey(g.grantId), g);
	}

	/**
	 * Change where a grant is proved. The grant itself is never written again.
	 *
	 * @param {string} grantId
	 * @param {(g: StoredSignInGrant) => { addresses: GrantAddress[], providerPeerId?: string, formerPeerIds?: string[] } | null} change
	 *   null: nothing to write
	 */
	async function update(grantId, change) {
		const g = await held(grantId);
		const next = g && change(g);
		if (!next || dropped.has(grantId)) return;
		await grants.set(addressesKey(grantId), {
			addressesOf: grantId,
			addresses: next.addresses,
			providerPeerId: next.providerPeerId ?? g.providerPeerId,
			formerPeerIds: next.formerPeerIds ?? g.formerPeerIds
		});
		if (dropped.has(grantId)) await grants.delete(addressesKey(grantId));
	}

	/**
	 * Without an address, which is remembered as a former one: whoever answers there holds the
	 * key of a provider this grant had, and gets no command that an app still sends to it.
	 *
	 * @param {StoredSignInGrant} g @param {string} peerId
	 */
	function without(g, peerId) {
		const addresses = g.addresses.filter((a) => a.peerId !== peerId);
		return {
			addresses,
			providerPeerId: g.providerPeerId === peerId ? addresses[0].peerId : g.providerPeerId,
			formerPeerIds: [...new Set([...g.formerPeerIds, peerId])]
		};
	}

	/** @param {string} grantId */
	async function drop(grantId) {
		dropped.add(grantId);
		await grants.delete(signInGrantKey(grantId));
		await grants.delete(addressesKey(grantId));
	}

	/**
	 * The grant was proved at an address: keep it, beside the others (§6.5). An address the
	 * grant was never proved at is told to the app, which SHOULD tell its user.
	 *
	 * @param {string} grantId
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {string[]} [given] multiaddrs the user gave for it
	 */
	async function noteProved(grantId, connection, given = []) {
		const peerId = connection.remotePeer.toString();
		const at = now();
		// Only a dialled address says how to get there again.
		const reached = connection.direction === 'outbound' ? [connection.remoteAddr.toString()] : [];
		let isNew = false;
		await update(grantId, (g) => {
			const old = g.addresses.find((a) => a.peerId === peerId);
			const addrs = [...new Set([...reached, ...given, ...(old?.addrs ?? [])])].slice(0, MAX_ADDRS);
			isNew = !old;
			const same =
				old &&
				g.providerPeerId === peerId &&
				!old.failingSince &&
				at - old.provedAt < PROVED_NOTE_MS &&
				addrs.every((a) => old.addrs.includes(a));
			if (same) return null;
			const address = { peerId, addrs, provedAt: at, failingSince: 0 };
			return {
				providerPeerId: peerId,
				addresses: [address, ...g.addresses.filter((a) => a.peerId !== peerId)],
				formerPeerIds: g.formerPeerIds.filter((p) => p !== peerId)
			};
		});
		if (isNew) {
			const g = await held(grantId);
			if (g) emit('grant:address', { grant: shownGrant(g), peerId });
		}
	}

	/**
	 * The grant was not proved at an address: it goes after 30 days of that, but never the only one.
	 *
	 * @param {string} grantId @param {string} peerId
	 */
	async function noteFailed(grantId, peerId) {
		const at = now();
		await update(grantId, (g) => {
			const a = g.addresses.find((x) => x.peerId === peerId);
			if (!a) return null;
			if (!a.failingSince) {
				return { addresses: g.addresses.map((x) => (x === a ? { ...a, failingSince: at } : x)) };
			}
			if (at - a.failingSince <= ADDRESS_KEPT_MS || g.addresses.length < 2) return null;
			return without(g, peerId);
		});
	}

	/** @param {string} grantId @param {string} peerId */
	async function removeAddress(grantId, peerId) {
		let removed = false;
		await update(grantId, (g) => {
			if (g.addresses.length < 2 || !g.addresses.some((a) => a.peerId === peerId)) return null;
			removed = true;
			return without(g, peerId);
		});
		return removed;
	}

	/** @param {StoredSignInGrant} grant @param {string} peerId @param {unknown} [cause] */
	const notProved = (grant, peerId, cause) =>
		new UcepError('SIGN_IN_FAILED', 'the app at this address did not prove the grant', {
			signIn: { proved: false, grantId: grant.grantId, peerId },
			...(cause === undefined ? {} : { cause })
		});

	/**
	 * The first request of a sign-in (§6.3, steps 1 to 3): whether the peer at the other end of
	 * this connection proves that it holds the grant. No code in any other answer is acted on:
	 * whoever answers there has shown nothing.
	 *
	 * @param {StoredSignInGrant} grant
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {string} protocol
	 * @param {ConnectionState} state
	 * @param {AbortSignal | undefined} signal
	 * @returns {Promise<{ outcome: 'proved' | 'refused' | 'nothing', retryAfterMs?: number }>}
	 *   `refused`: it does not hold the grant; `nothing`: no answer, or one that proves nothing,
	 *   which is worth another try, after `retryAfterMs`
	 */
	async function ask(grant, connection, protocol, state, signal) {
		const secret = fromHex(grant.secretHex);
		const nonceC = randomBytes(32);
		// Both PeerIds from the connection, never from a message.
		const lines = {
			extensionId: grant.extensionId,
			grantId: grant.grantId,
			providerPeerId: connection.remotePeer.toString(),
			consumerPeerId: libp2p.peerId.toString(),
			nonceC
		};
		state.pending = null;
		const proof = await signInProofA(secret, signInAsk(lines));
		// When its time is over the stream is reset, and no later answer to this request is taken.
		const limit = AbortSignal.timeout(TIMEOUTS.firstAnswer);
		const res = await send(
			connection,
			protocol,
			{
				signIn: {
					extensionId: grant.extensionId,
					grantId: grant.grantId,
					nonce: nonceC,
					proof,
					timestamp: BigInt(now())
				}
			},
			{ signal: both(signal, limit) }
		);
		const a = res.signIn;
		if (a?.status === 'DENIED' && a.errorCode === 'SIGN_IN_FAILED') return { outcome: 'refused' };
		if (a?.status !== 'PENDING') return { outcome: 'nothing', retryAfterMs: waitFor(a) };
		if (!isId(a.signInId) || !is32(a.nonce) || !is32(a.proof)) return { outcome: 'refused' };
		const transcript = signInTranscript({ ...lines, signInId: a.signInId, nonceP: a.nonce });
		if (!constantTimeEqual(await signInProofP(secret, transcript), a.proof)) {
			return { outcome: 'refused' };
		}
		state.proved.add(grant.grantId);
		state.pending = {
			grantId: grant.grantId,
			signInId: a.signInId,
			transcript,
			at: Date.now()
		};
		return { outcome: 'proved' };
	}

	/**
	 * The tries at one address of a grant: whether its provider proves itself there. As long as
	 * nothing was proved, each next one comes after a pause. The pauses add up to `MAX_WAIT_MS` at
	 * most, and one that would go beyond that is not begun (§6.3).
	 *
	 * @param {StoredSignInGrant} grant
	 * @param {{ peerId: string, addrs: string[] }} address
	 * @param {{ version?: string, signal?: AbortSignal, quick?: boolean, waited?: Map<string, number> }} options
	 *   `quick`: there are other addresses to try, so this one gets less time; `waited`: how long this
	 *   call has waited, by `<grantId>|<peerId>`
	 * @returns {() => Promise<At | null>} the next try. Null: nothing was proved, and it is worth
	 *   another one. Throws when the tries here are over.
	 */
	function triesAt(
		grant,
		{ peerId, addrs },
		{ version, signal, quick = false, waited = new Map() }
	) {
		const here = `${grant.grantId}|${peerId}`;
		const spent = () => waited.get(here) ?? 0;
		/** @type {string | undefined} */ let protocol;
		let tries = 0;
		let least = 0;
		return async () => {
			protocol ??= await protocolAt(peerId, addrs, grant.extensionId, version);
			if (tries) {
				waited.set(here, spent() + pauseLength(tries - 1, least));
				await pause(tries - 1, signal, least);
			}
			tries++;
			const limit = AbortSignal.timeout(quick ? TIMEOUTS.online : TIMEOUTS.answer);
			const connection = await connect(peerId, addrs, both(signal, limit));
			// The dial may be by an address only: the key at the other end counts.
			if (connection.remotePeer.toString() !== peerId) throw notProved(grant, peerId);
			const state = stateOf(connection, grant.extensionId);
			const at = { grant, peerId, protocol, connection, state };
			if (state.proved.has(grant.grantId)) return at;
			/** @type {unknown} */ let cause;
			least = 0;
			try {
				const { outcome, retryAfterMs = 0 } = await inTurn(state, async () =>
					state.proved.has(grant.grantId)
						? { outcome: /** @type {const} */ ('proved'), retryAfterMs: 0 }
						: ask(grant, connection, at.protocol, state, signal)
				);
				if (outcome === 'proved') return at;
				if (outcome === 'refused') tries = TRIES;
				least = retryAfterMs;
			} catch (error) {
				signal?.throwIfAborted();
				cause = error;
			}
			if (tries >= TRIES || spent() + pauseLength(tries - 1, least) > MAX_WAIT_MS) {
				throw notProved(grant, peerId, cause);
			}
			return null;
		};
	}

	/**
	 * A connection to one address of a grant on which its provider proved itself.
	 *
	 * @param {StoredSignInGrant} grant
	 * @param {{ peerId: string, addrs: string[] }} address
	 * @param {{ version?: string, signal?: AbortSignal }} options
	 * @returns {Promise<At>}
	 */
	async function reachAt(grant, address, options) {
		const next = triesAt(grant, address, options);
		for (;;) {
			const at = await next();
			if (at) return at;
		}
	}

	/**
	 * A connection to the provider of a grant this consumer holds for an address, on which the
	 * provider proved itself. All addresses of the grant are tried, the asked one first, before the
	 * consumer waits at one: a peer that proved nothing must not hold up what another address can
	 * serve. Then an older grant for the same address, if there is one.
	 *
	 * @param {string} peerId
	 * @param {string} extensionId
	 * @param {{ grantId?: string, version?: string, signal?: AbortSignal, refusals?: Map<string, unknown>, waited?: Map<string, number> }} options
	 *   by `<grantId>|<peerId>`, `refusals`: what this call was already refused, not asked again;
	 *   `waited`: how long it has waited there
	 * @returns {Promise<At>}
	 */
	async function reach(
		peerId,
		extensionId,
		{ grantId, version, signal, refusals = new Map(), waited = new Map() }
	) {
		const tried = new Set();
		/** @type {unknown} */ let refused;
		/** @type {unknown} */ let unreachable;
		for (;;) {
			// Read again each time: a record that was replaced or removed on another device
			// meanwhile is the answer (§6.3).
			const grant = (await heldFor(peerId, extensionId, grantId)).find(
				(g) => !tried.has(g.grantId)
			);
			if (!grant) break;
			tried.add(grant.grantId);
			const order = [
				...grant.addresses.filter((a) => a.peerId === peerId),
				...grant.addresses.filter((a) => a.peerId !== peerId)
			];
			const quick = order.length > 1;
			const visits = order.map((address) => ({
				address,
				next: triesAt(grant, address, { version, signal, quick, waited })
			}));
			/** @param {typeof visits[number]} visit @returns {Promise<At | null | undefined>} undefined: over */
			const go = async ({ address, next }) => {
				try {
					const refusal = refusals.get(`${grant.grantId}|${address.peerId}`);
					if (refusal) throw refusal;
					const at = await next();
					if (at) await noteProved(grant.grantId, at.connection);
					return at;
				} catch (error) {
					signal?.throwIfAborted();
					if (error instanceof UcepError && error.code === 'SIGN_IN_FAILED') refused ??= error;
					else unreachable ??= error;
					await noteFailed(grant.grantId, address.peerId);
				}
			};
			const waiting = [];
			for (const visit of visits) {
				const at = await go(visit);
				if (at) return at;
				if (at === null) waiting.push(visit);
			}
			for (const visit of waiting) {
				/** @type {Awaited<ReturnType<typeof go>>} */ let at = null;
				while (at === null) at = await go(visit);
				if (at) return at;
			}
		}
		throw (
			refused ??
			unreachable ??
			new UcepError('PAIRING_REQUIRED', 'the grant for this address is no longer there')
		);
	}

	/** Whether the connection holds a session of this grant. @param {At} at */
	const isLive = ({ grant, state }) =>
		state.session?.grantId === grant.grantId &&
		Math.floor(now() / 1000) + STATEMENT_MARGIN_SECONDS < state.session.endsAt;

	/**
	 * Run a request under a session of this grant: signed in, and no sign-in to another grant on the
	 * same connection before it is answered (§6.4, one session per connection and extension).
	 *
	 * @template T
	 * @param {At} at
	 * @param {AbortSignal | undefined} signal
	 * @param {() => Promise<T>} fn
	 * @returns {Promise<T>}
	 */
	async function underSession(at, signal, fn) {
		do await openSession(at, signal);
		while (!isLive(at));
		// Nothing awaited between the check and this: the session is this grant's until `fn` ends.
		const run = fn();
		const settled = run.then(
			() => {},
			() => {}
		);
		at.state.using.add(settled);
		try {
			return await run;
		} finally {
			at.state.using.delete(settled);
		}
	}

	/**
	 * Sign in on a connection whose peer proved the grant, unless it holds a session already
	 * (§6.3, steps 3 and 4). This is the only place where the app is asked for a statement, and
	 * only when the one of the day is missing.
	 *
	 * @param {At} at
	 * @param {AbortSignal | undefined} signal
	 */
	async function openSession(at, signal) {
		const { grant, connection, state, peerId } = at;
		const live = () => isLive(at);
		if (live()) return;
		const known = { proved: true, grantId: grant.grantId, peerId };
		// Said before anybody is asked to sign.
		if (grant.did !== did()) {
			throw new UcepError('DID_MISMATCH', 'this grant binds another DID', { signIn: known });
		}
		await inTurn(state, async () => {
			for (let attempt = 0; !live(); attempt++) {
				const failed = await tryOnce(at, signal);
				if (!failed) return;
				const { answer, cause, retryAfterMs = waitFor(answer) } = failed;
				const code = errorCodeOf(answer?.errorCode, 'SIGN_IN_FAILED');
				if (code === 'GRANT_EXPIRED') throw expired(grant, peerId);
				if (code === 'STATEMENT_REFUSED') {
					throw new UcepError(code, 'the provider did not take the statement', {
						signIn: {
							...known,
							providerTime: Number(answer.providerTime ?? 0n),
							ownTime: Math.floor(now() / 1000)
						}
					});
				}
				if (code === 'DID_MISMATCH') {
					throw new UcepError(code, 'this grant binds another DID', { signIn: known });
				}
				// It had proved the grant, so this is no refusal: start again, a few times, on
				// the connection there is then.
				if (connection.status !== 'open') throw new NotSent(cause ?? new Error('it closed'));
				if (attempt + 1 >= TRIES) {
					throw new UcepError(code, 'the sign-in did not succeed', {
						signIn: { ...known, ...(retryAfterMs ? { retryAfterMs } : {}) },
						...(cause === undefined ? {} : { cause })
					});
				}
				await pause(attempt, signal, retryAfterMs);
			}
		});
	}

	/**
	 * One sign-in, from the pending one that `ask` left or from a new first request.
	 *
	 * @param {At} at
	 * @param {AbortSignal | undefined} signal
	 * @returns {Promise<{ answer?: any, cause?: unknown, retryAfterMs?: number } | null>} null: the
	 *   connection holds a session. Throws when the peer does not hold the grant any more, and what the app's
	 *   callback threw.
	 */
	async function tryOnce({ grant, connection, protocol, state, peerId }, signal) {
		const fresh = () =>
			state.pending?.grantId === grant.grantId && Date.now() - state.pending.at < PENDING_FRESH_MS;
		/** A new first request, on a connection whose peer had proved the grant before. */
		const again = async () => {
			let asked;
			try {
				asked = await ask(grant, connection, protocol, state, signal);
			} catch (cause) {
				signal?.throwIfAborted();
				return { cause };
			}
			if (asked.outcome === 'proved') return null;
			if (asked.outcome === 'nothing') return { retryAfterMs: asked.retryAfterMs };
			// It held the grant a moment ago and does not now: revoked, or replaced.
			state.proved.delete(grant.grantId);
			if (state.session?.grantId === grant.grantId) state.session = null;
			throw notProved(grant, peerId);
		};
		// The provider first: a person signs only for one that is there.
		if (!fresh()) {
			const broke = await again();
			if (broke) return broke;
		}
		const s = await statements.get({ signal });
		// The prompt may have taken longer than the pending sign-in lasts.
		if (!fresh()) {
			const broke = await again();
			if (broke) return broke;
		}
		if (state.session && state.session.grantId !== grant.grantId) {
			// The provider switches to this grant while the answer is on its way: what runs under
			// the other one is answered first, and nothing new begins under it.
			state.session = null;
			await until(Promise.all(state.using), signal);
		}
		const pending = /** @type {NonNullable<ConnectionState['pending']>} */ (state.pending);
		state.pending = null; // used once
		const proof = await signInProofC(fromHex(grant.secretHex), pending.transcript, s.statement);
		let answer;
		try {
			const res = await send(
				connection,
				protocol,
				{
					signIn: {
						extensionId: grant.extensionId,
						signInId: pending.signInId,
						did: s.did,
						statement: s.statement,
						statementProof: s.proof,
						proof,
						timestamp: BigInt(now())
					}
				},
				{ signal }
			);
			answer = res.signIn;
		} catch (cause) {
			signal?.throwIfAborted();
			return { cause };
		}
		if (answer?.status !== 'GRANTED') return { answer };
		state.session = { grantId: grant.grantId, endsAt: s.expiresAt };
		return null;
	}

	/** @param {StoredSignInGrant} grant @param {string} peerId */
	function expired(grant, peerId) {
		// Whoever holds the secret can say this. It counts when the own record says so too.
		const ownRecordExpired = Boolean(grant.expiresAt && grant.expiresAt < now());
		return new UcepError(
			'GRANT_EXPIRED',
			ownRecordExpired ? 'GRANT_EXPIRED' : 'the provider says that this grant has expired',
			{ signIn: { proved: true, grantId: grant.grantId, peerId, ownRecordExpired } }
		);
	}

	/** The connections that are signed in now, as far as this consumer knows. */
	function sessions() {
		const at = Math.floor(now() / 1000);
		return libp2p.getConnections().flatMap((c) =>
			[...(states.get(c)?.values() ?? [])]
				.filter((s) => s.session && s.session.endsAt > at && c.status === 'open')
				.filter((s) => !dropped.has(s.session?.grantId))
				.map((s) => ({
					.../** @type {NonNullable<ConnectionState['session']>} */ (s.session),
					peerId: c.remotePeer.toString(),
					limited: c.limits != null
				}))
		);
	}

	return {
		heldFor,
		held,
		drop,
		reach,
		reachAt,
		add,
		all,
		openSession,
		underSession,
		noteProved,
		removeAddress,
		expired,
		pause,
		sessions,
		/**
		 * Whether the peer of a connection proved a grant that this consumer still holds: what it
		 * proved under the secret of one that was replaced or dropped does not count (§5.3).
		 *
		 * @param {import('@libp2p/interface').Connection} connection @param {string} extensionId
		 */
		async proved(connection, extensionId) {
			for (const grantId of states.get(connection)?.get(extensionId)?.proved ?? []) {
				if (await held(grantId)) return true;
			}
			return false;
		},
		TRIES
	};
}
