// SPDX-License-Identifier: MIT
// The consumer: discovers extensions through identify, keeps a catalogue
// with online status, calls commands, and pairs (ucep.md §4, §7;
// ucep-auth.md §5). With a grant that has a secret it signs in on every
// connection it uses (ucep-auth.md §6.3 to §6.5; consumer-sign-in.js).
//
//   const consumer = createConsumer({ libp2p, label: 'Belege, Laptop' })
//   await consumer.start()
//   await consumer.pairWithInvitation(scannedText)
//   const result = await consumer.call(providerPeerId, 'invoice', 'status', { documentId })

import { peerIdFromString } from '@libp2p/peer-id';
import { multiaddr } from '@multiformats/multiaddr';
import { pbStream } from '@libp2p/utils';

import { NotSent, both, createSignIn, hasSecret, shownGrant } from './consumer-sign-in.js';
import { fromHex, randomBytes, toBase64url, toHex } from './crypto.js';
import { canonicalDidKey } from './did.js';
import { parseInvitation, parseProviderInput } from './links.js';
import { ext } from './pb/messages.js';
import {
	LIMITS,
	PAIRING_SINCE,
	TIMEOUTS,
	UcepError,
	compatible,
	errorCodeOf,
	isId,
	isLimited,
	ownLimits,
	parseProtocolId,
	statedLimits
} from './protocol.js';
import { provesReplaced } from './sign-in.js';
import { createStatements, until } from './statements.js';
import { memoryStore } from './store.js';
import {
	inBandCommitment,
	inBandTranscript,
	invitationTranscript,
	pairingProof,
	replaceProof,
	shortAuthString,
	transcriptHash
} from './transcript.js';

const CHECK_INTERVAL_MS = 60_000;
/**
 * How often a direct connection is tried to a peer reached only through a
 * relay. The try runs beside the calls: none waits for it.
 */
const UPGRADE_INTERVAL_MS = 60_000;
/**
 * How long a pairing at a provider that offers sign-in is asked for when nobody answers
 * (ucep-auth.md §5): this long after step 1 in-band, and this long after the end of the invitation.
 * Until then a grant may wait to be fetched, or its answer be repeated.
 */
const ASK_IN_BAND_MS = 6 * 60_000;
const ASK_PAST_INVITATION_MS = 4 * 60_000;
/** The longest pause between two of those requests: a grant waits for 2 minutes only. */
const MAX_ASK_PAUSE_MS = 5_000;
/** What `withProvider` is told when the connection holds no session, although it signed in. */
const AGAIN = Symbol('again');

/**
 * What dialling an address gives: a `relayed` connection, a direct one
 * `arranged` through a relay (WebRTC), or a `direct` one.
 *
 * @param {import('@multiformats/multiaddr').Multiaddr} address
 * @returns {'relayed' | 'arranged' | 'direct'}
 */
function wayOf(address) {
	const names = address.getComponents().map((c) => c.name);
	const relay = names.lastIndexOf('p2p-circuit');
	if (relay < 0) return 'direct';
	return names.slice(relay + 1).some((name) => name !== 'p2p') ? 'arranged' : 'relayed';
}

/**
 * What a failed command's `data` says besides the code: the JSON as sent, or nothing when there
 * is none or it is no JSON (the code still counts).
 *
 * @param {string | undefined} text
 */
function dataOf(text) {
	if (text === undefined) return undefined;
	try {
		return JSON.parse(text);
	} catch {
		return undefined;
	}
}

/**
 * The result of a command, or its error.
 *
 * @param {any} c the CommandResponse
 */
function resultOf(c) {
	if (!c.success) {
		const code = errorCodeOf(c.errorCode);
		throw new UcepError(code, c.error || code, { data: dataOf(c.data) });
	}
	return c.data === undefined ? undefined : JSON.parse(c.data);
}

/**
 * @typedef {object} CatalogueEntry one extension on one provider (ucep.md §4.1)
 * @property {string} peerId
 * @property {string} protocol
 * @property {string} extensionId
 * @property {string} version
 * @property {any | null} manifest
 * @property {boolean} [manifestProved] the manifest came over a connection on which the provider had
 *   proved a grant this consumer holds. Without it a manifest is what some peer at this address
 *   says, and at the address of a grant with a secret no reason for anything (ucep-auth.md §6.3)
 * @property {'online' | 'withdrawn' | 'offline' | 'unknown'} status
 * @property {number} firstSeen
 * @property {number} lastSeen
 */

/**
 * @typedef {object} PeerGrant a grant of a provider that does not offer sign-in: it belongs to this
 *   node's PeerId and is lost with it. For the change-over only (ucep-auth.md §6)
 * @property {string} providerPeerId
 * @property {string} extensionId
 * @property {string} grantId
 * @property {string[]} scopes
 * @property {number} expiresAt
 */

/** @typedef {import('./consumer-sign-in.js').SignInGrant} SignInGrant */
/** @typedef {import('./consumer-sign-in.js').StoredSignInGrant} StoredSignInGrant */

/**
 * @typedef {PeerGrant | SignInGrant} ConsumerGrant what the consumer keeps of a pairing, as the app
 *   sees it. A grant to sign in to has `signIn: true`; its secret stays in the store.
 */

/**
 * @typedef {ConsumerGrant & { replaced?: string, keptBeside?: string }} Paired the grant of a
 *   pairing. `replaced`: the grantId it took the place of. `keptBeside`: a grant that was named, and
 *   that the provider granted without proving it back: both stand now, and the app tells its user
 *   that this is another pairing, not the old one renewed (ucep-auth.md §5.3).
 */

/**
 * @param {object} init
 * @param {import('@libp2p/interface').Libp2p} init.libp2p
 * @param {string} [init.label] shown to the provider's human, e.g. "Belege, Laptop"
 * @param {string} [init.did] bind this DID to pairings (ucep-auth.md §9): a `did:key` with an
 *   Ed25519 or a P-256 key; a P-256 key spelled with the uncompressed point is bound in the
 *   compressed spelling (`canonicalDidKey`)
 * @param {(transcriptHash: Uint8Array) => Promise<import('./did.js').DidProof>} [init.signDid] proves `did`
 *   in a pairing. A consumer that can sign in asks its passkey with `userVerification: 'required'`
 *   here too: a provider that offers sign-in takes no other proof (§9)
 * @param {(hash: Uint8Array, info: import('./statements.js').StatementInfo) => Promise<import('./did.js').DidProof>} [init.signStatement]
 *   signs a statement with the key of `did` (ucep-auth.md §6.2): `hash` is what is signed. With a
 *   passkey it is the challenge of an assertion with `userVerification: 'required'`. It is asked
 *   once per PeerId and day, only within a call the app made, and calls at the same time share
 *   the answer. With `did` and `signDid` it makes this a consumer that can sign in; without it a
 *   provider that offers sign-in refuses the pairing.
 * @param {number} [init.statementSeconds] how long a statement lasts: at most, and without it,
 *   86 400 (24 hours)
 * @param {{ grants?: import('./store.js').KeyValue<PeerGrant | StoredSignInGrant>, catalogue?: import('./store.js').KeyValue<CatalogueEntry>, statements?: import('./store.js').KeyValue<import('./statements.js').StoredStatement> }} [init.store]
 *   `grants` holds secrets: encrypt it, and share it between devices of one user at most.
 *   `statements` belongs to this device and must never be shared; without it a statement lasts as
 *   long as this object, and it is of use after a reload only when the libp2p key is kept too
 * @param {number} [init.signInPauseMs] the pause before a sign-in that broke off is started again;
 *   it doubles each time
 * @param {() => number} [init.now]
 * @param {Partial<import('./protocol.js').MessageLimits>} [init.limits] the most this consumer
 *   sends and reads; a call uses min(these, what the provider's manifest states), and the
 *   defaults of ucep.md §11 where it states none (§11.1). Without it: the defaults.
 */
export function createConsumer({
	libp2p,
	label = '',
	did = '',
	signDid,
	signStatement,
	statementSeconds,
	store = {},
	signInPauseMs = 500,
	now = () => Date.now(),
	limits: wanted
}) {
	const own = ownLimits(wanted);
	/** @type {import('./store.js').KeyValue<any>} */
	const grants = store.grants ?? memoryStore();
	/** Whether this consumer can sign in: what `PairRequest.signIn` says (ucep-auth.md §6.1). */
	const canSignIn = Boolean(did && signDid && signStatement);
	/** @type {import('./store.js').KeyValue<CatalogueEntry>} */
	const catalogue = store.catalogue ?? memoryStore();
	/** @type {Map<string, number>} last online check per peer */
	const checked = new Map();
	/** @type {Map<string, number>} when a direct connection was last tried, per peer */
	const upgradeTried = new Map();
	/** @type {Map<string, { stop: () => void, over: Promise<void> }>} the tries that run now, per peer */
	const upgrades = new Map();
	const events = new EventTarget();
	const changed = () => events.dispatchEvent(new CustomEvent('catalogue:change'));
	const key = (/** @type {string} */ peer, /** @type {string} */ protocol) => `${peer}|${protocol}`;
	const grantKey = (/** @type {string} */ peer, /** @type {string} */ id) => `${peer}|${id}`;

	/**
	 * The DID a pairing binds, in the spelling a provider verifies: a passkey provider may spell
	 * its P-256 `did:key` with the uncompressed point, which becomes the compressed one. Same key,
	 * same proof. A DID no provider could verify is refused here, before anything is sent, with
	 * the code the provider would answer.
	 */
	function boundDid() {
		if (!did) return '';
		try {
			return canonicalDidKey(did);
		} catch (e) {
			throw new UcepError('DID_SIGNATURE_INVALID', `did: ${/** @type {Error} */ (e).message}`);
		}
	}

	/**
	 * An open connection to the peer, a direct one first; null when there is none.
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @returns {import('@libp2p/interface').Connection | null}
	 */
	function openConnection(id) {
		const open = libp2p.getConnections(id).filter((c) => c.status === 'open');
		return open.find((c) => c.limits == null) ?? open[0] ?? null;
	}

	/**
	 * The addresses to reach a peer at: the given ones, else what the peer
	 * store knows. Each names the peer, so that libp2p accepts no other there.
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @param {string[]} given
	 */
	async function addressesOf(id, given) {
		const addresses = given.length
			? given.map((a) => multiaddr(a))
			: ((await libp2p.peerStore.get(id).catch(() => null))?.addresses ?? []).map(
					(a) => a.multiaddr
				);
		return addresses.map((a) =>
			a.getComponents().at(-1)?.name === 'p2p' ? a : a.encapsulate(`/p2p/${id}`)
		);
	}

	/**
	 * Try for a direct connection to a peer reached through a relay, beside
	 * whatever is going on: at most once a minute, and nobody waits for it. Once
	 * it is open, `openConnection` prefers it.
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @param {string[]} given
	 */
	function tryDirect(id, given) {
		const peer = id.toString();
		if (upgrades.has(peer)) return;
		if (now() - (upgradeTried.get(peer) ?? 0) < UPGRADE_INTERVAL_MS) return;
		const tried = new AbortController();
		const timer = setTimeout(() => tried.abort(), TIMEOUTS.online);
		const over = (async () => {
			const known = await addressesOf(id, []);
			if (given.length) known.push(...(await addressesOf(id, given)));
			const ways = known.filter((a) => wayOf(a) !== 'relayed');
			// Before identify has told them there may be none: the next call tries.
			if (!ways.length || tried.signal.aborted) return;
			upgradeTried.set(peer, now());
			await libp2p.dial(ways, { signal: tried.signal });
		})()
			.catch(() => {})
			.finally(() => {
				clearTimeout(timer);
				upgrades.delete(peer);
			});
		upgrades.set(peer, { stop: () => tried.abort(), over });
	}

	/**
	 * Wait for the direct try that runs now, if one does: what a request does
	 * that is too large for a limited connection, and nothing else.
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @returns {Promise<boolean>} whether a connection is open that carries it
	 */
	async function directCame(id) {
		await upgrades.get(id.toString())?.over;
		const open = openConnection(id);
		return open !== null && !isLimited(open);
	}

	/**
	 * The open connection to a peer, or null. While it is a relayed one, a
	 * direct one is tried beside it.
	 *
	 * Without reusing it, libp2p opens a new relayed connection for every call
	 * while the only one is limited, and the provider refuses them once more
	 * than five a second arrive from the relay's address (libp2p's inbound
	 * threshold).
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @param {string[]} given
	 */
	function reuse(id, given) {
		const open = openConnection(id);
		if (open?.limits != null) tryDirect(id, given);
		return open;
	}

	/**
	 * A new connection to a peer, over the way that is there soonest: WebRTC
	 * addresses come after all others. libp2p sorts them before the relayed
	 * ones and gives each six seconds, longer than a call may take when the
	 * two browsers cannot reach each other.
	 *
	 * @param {import('@libp2p/interface').PeerId} id
	 * @param {string[]} given
	 * @param {AbortSignal} signal
	 * @param {import('@libp2p/interface').Connection | null} [failed] an open one that opened no stream
	 */
	async function dialSoonest(id, given, signal, failed = null) {
		const ways = await addressesOf(id, given);
		const soon = ways.filter((a) => wayOf(a) !== 'arranged');
		const later = ways.filter((a) => wayOf(a) === 'arranged');
		// libp2p has one dial per peer: this one would join a direct try that
		// still runs, and wait for it.
		const running = upgrades.get(id.toString());
		running?.stop();
		await running?.over;
		const already = openConnection(id);
		if (already && already !== failed) return already;
		try {
			if (soon.length && later.length) {
				try {
					return await libp2p.dial(soon, { signal });
				} catch (error) {
					if (signal.aborted) throw error;
					return await libp2p.dial(later, { signal });
				}
			}
			return await libp2p.dial(given.length ? ways : id, { signal });
		} catch (error) {
			// libp2p refuses a second connection to the relayed address one is
			// already open to (WebRTC was arranged over it): that one serves.
			const open = openConnection(id);
			if (!open) throw error;
			return open;
		} finally {
			reuse(id, given);
		}
	}

	/**
	 * How large a request is. Too large is said here, before anything is sent: a provider would only
	 * reset the stream (ucep.md §11.1).
	 *
	 * @param {any} request
	 * @param {import('./protocol.js').MessageLimits} allowed
	 */
	function sizeOf(request, allowed) {
		const size = ext.Request.encode(request).length;
		if (size > allowed.request) {
			throw new UcepError('TOO_LARGE', `request of ${size} bytes, at most ${allowed.request}`, {
				limit: allowed.request,
				part: 'request'
			});
		}
		return size;
	}

	const needsDirect = () =>
		new UcepError('TOO_LARGE', 'open a direct connection first', {
			limit: LIMITS.request,
			part: 'request'
		});

	/**
	 * @param {import('@libp2p/interface').Stream} stream
	 * @param {any} request
	 * @param {import('./protocol.js').MessageLimits} allowed
	 * @param {AbortSignal} signal
	 */
	async function talk(stream, request, allowed, signal) {
		try {
			const pb = pbStream(stream, { maxDataLength: allowed.response });
			await pb.write(request, ext.Request, { signal });
			const response = await pb.read(ext.Response, { signal });
			await stream.close({ signal }).catch(() => {});
			return response;
		} catch (error) {
			stream.abort(error instanceof Error ? error : new Error(String(error)));
			const name = /** @type {any} */ (error)?.name;
			if (name === 'InvalidDataLengthError' || name === 'InvalidDataLengthLengthError') {
				throw new UcepError('TOO_LARGE', `answer longer than ${allowed.response} bytes`, {
					limit: allowed.response,
					part: 'response'
				});
			}
			throw error;
		}
	}

	/**
	 * One request, one response, on this very connection and on no other: what a sign-in needs, and
	 * every request that runs under one (ucep-auth.md §6.4). Throws `NotSent` when no stream could
	 * be opened on it.
	 *
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {string} protocol
	 * @param {any} request
	 * @param {{ signal?: AbortSignal, limits?: import('./protocol.js').MessageLimits }} [options]
	 */
	async function exchangeOn(connection, protocol, request, { signal, limits } = {}) {
		const allowed = limits ?? { request: LIMITS.request, response: own.response };
		if (sizeOf(request, allowed) > LIMITS.request && isLimited(connection)) throw needsDirect();
		const s = signal ?? AbortSignal.timeout(TIMEOUTS.answer);
		const stream = await connection
			.newStream(protocol, { runOnLimitedConnection: true, signal: s })
			.catch((/** @type {unknown} */ error) => {
				signal?.throwIfAborted();
				throw new NotSent(error);
			});
		return talk(stream, request, allowed, s);
	}

	/**
	 * One request, one response (ucep.md §5), on whatever connection there is.
	 *
	 * @param {string | import('@libp2p/interface').PeerId} peer
	 * @param {string} protocol
	 * @param {any} request
	 * @param {{ signal?: AbortSignal, addrs?: string[], limits?: import('./protocol.js').MessageLimits }} [options]
	 *   `limits`: what this exchange may send and read off a limited connection; without it the defaults
	 */
	async function exchange(peer, protocol, request, options = {}) {
		return (await exchangeVia(peer, protocol, request, options)).response;
	}

	/**
	 * `exchange`, and the connection it ran on.
	 *
	 * @param {string | import('@libp2p/interface').PeerId} peer
	 * @param {string} protocol
	 * @param {any} request
	 * @param {{ signal?: AbortSignal, addrs?: string[], limits?: import('./protocol.js').MessageLimits }} options
	 */
	async function exchangeVia(peer, protocol, request, { signal, addrs = [], limits }) {
		const id = typeof peer === 'string' ? peerIdFromString(peer) : peer;
		const allowed = limits ?? { request: LIMITS.request, response: own.response };
		const size = sizeOf(request, allowed);
		const s = signal ?? AbortSignal.timeout(TIMEOUTS.answer);
		const options = { runOnLimitedConnection: true, signal: s };
		const reused = reuse(id, addrs);
		let connection = reused ?? (await dialSoonest(id, addrs, s));
		// More than this connection carries, and nothing has been sent yet.
		if (size > LIMITS.request && isLimited(connection) && (await directCame(id))) {
			connection = openConnection(id) ?? connection;
		}
		const stream = await connection.newStream(protocol, options).catch(async (error) => {
			if (connection !== reused || s.aborted) throw error;
			// It only looked open.
			return (await dialSoonest(id, addrs, s, reused)).newStream(protocol, options);
		});
		// On a limited connection the stated limits do not hold: 64 KiB both ways.
		const via = libp2p.getConnections(id).find((c) => c.streams?.includes(stream));
		if (size > LIMITS.request && isLimited(via)) {
			stream.abort(new Error('request too large for a limited connection'));
			throw needsDirect();
		}
		return { response: await talk(stream, request, allowed, s), connection: via };
	}

	/**
	 * A connection to a peer: one that is open, or a new one. What comes back is one connection,
	 * and the caller stays on it.
	 *
	 * @param {string} peer
	 * @param {string[]} addrs where it was reached before
	 * @param {AbortSignal} signal
	 */
	async function connect(peer, addrs, signal) {
		const id = peerIdFromString(peer);
		const open = reuse(id, addrs);
		if (open) return open;
		if (addrs.length) {
			await libp2p.peerStore
				.merge(id, { multiaddrs: addrs.map((a) => multiaddr(a)) })
				.catch(() => {});
		}
		return dialSoonest(id, [], signal);
	}

	/** @param {string} peer @param {string[]} protocols */
	async function seen(peer, protocols) {
		const offered = new Set(protocols.filter((p) => parseProtocolId(p)));
		let any = false;
		for (const entry of await catalogue.values()) {
			if (entry.peerId !== peer) continue;
			const status = offered.has(entry.protocol) ? 'online' : 'withdrawn';
			if (entry.status !== status) {
				await catalogue.set(key(peer, entry.protocol), {
					...entry,
					status,
					lastSeen: status === 'online' ? now() : entry.lastSeen
				});
				any = true;
			}
			offered.delete(entry.protocol);
		}
		for (const protocol of offered) {
			const p = /** @type {NonNullable<ReturnType<typeof parseProtocolId>>} */ (
				parseProtocolId(protocol)
			);
			/** @type {CatalogueEntry} */
			const entry = {
				peerId: peer,
				protocol,
				extensionId: p.extensionId,
				version: p.version,
				manifest: null,
				status: 'online',
				firstSeen: now(),
				lastSeen: now()
			};
			await catalogue.set(key(peer, protocol), entry);
			any = true;
			// The manifest describes; it never instructs (§4). Nobody waits for this answer, so it
			// may come after one on a connection that proved a grant.
			fetchManifest(peer, protocol, undefined, { aside: true }).catch(() => {});
		}
		if (any) changed();
	}

	/** @param {string} peer */
	async function gone(peer) {
		let any = false;
		for (const entry of await catalogue.values()) {
			if (entry.peerId === peer && entry.status === 'online') {
				await catalogue.set(key(peer, entry.protocol), { ...entry, status: 'offline' });
				any = true;
			}
		}
		if (any) changed();
	}

	/** @param {CustomEvent<import('@libp2p/interface').IdentifyResult>} evt */
	const onIdentify = (evt) => void seen(evt.detail.peerId.toString(), evt.detail.protocols);
	/** @param {CustomEvent<import('@libp2p/interface').PeerUpdate>} evt */
	const onUpdate = (evt) => {
		const peer = evt.detail.peer;
		if (libp2p.getConnections(peer.id).length) void seen(peer.id.toString(), peer.protocols);
	};
	/** @param {CustomEvent<import('@libp2p/interface').PeerId>} evt */
	const onDisconnect = (evt) => void gone(evt.detail.toString());

	/**
	 * @param {string} peer
	 * @param {string} protocol
	 * @param {import('@libp2p/interface').Connection} [on] ask on this connection
	 * @param {{ aside?: boolean }} [options] `aside`: a look nobody waits for; its answer never takes
	 *   the place of one that is proved
	 */
	async function fetchManifest(peer, protocol, on, { aside = false } = {}) {
		const request = { manifest: { timestamp: BigInt(now()) } };
		const { response, connection } = on
			? { response: await exchangeOn(on, protocol, request), connection: on }
			: await exchangeVia(peer, protocol, request, {});
		const manifest = response.manifest?.manifest;
		if (!manifest) throw new UcepError('INTERNAL', 'no manifest');
		const { extensionId = '' } = parseProtocolId(protocol) ?? {};
		const manifestProved = connection ? await signing.proved(connection, extensionId) : false;
		// Read after that, so that what another answer brought meanwhile is seen.
		const entry = await catalogue.get(key(peer, protocol));
		if (entry && !(aside && entry.manifestProved && !manifestProved)) {
			await catalogue.set(key(peer, protocol), {
				...entry,
				manifest,
				manifestProved,
				lastSeen: now()
			});
			changed();
		}
		return manifest;
	}

	/**
	 * The protocol of an extension on a peer, from the catalogue.
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {string} [wanted] the version the consumer needs
	 */
	async function protocolOf(peer, extensionId, wanted) {
		const entries = (await catalogue.values()).filter(
			(e) =>
				e.peerId === peer &&
				e.extensionId === extensionId &&
				e.status !== 'withdrawn' &&
				(!wanted || compatible(e.version, wanted))
		);
		const best = entries.sort((a, b) => (a.version < b.version ? 1 : -1))[0];
		if (!best) throw new UcepError('UNKNOWN_EXTENSION', `${peer} does not serve ${extensionId}`);
		return best.protocol;
	}

	/**
	 * What a call to this protocol may send and read off a limited connection:
	 * min(own, the manifest's stated limits), the defaults where it states none
	 * or is not known (ucep.md §11.1).
	 *
	 * @param {string} peer
	 * @param {string} protocol
	 * @param {{ fetch?: boolean, refresh?: boolean }} [options] `fetch`: ask for the manifest
	 *   when the catalogue has none; `refresh`: ask for it anyway
	 * @returns {Promise<import('./protocol.js').MessageLimits>}
	 */
	async function limitsOf(peer, protocol, { fetch = false, refresh = false } = {}) {
		let manifest = refresh ? null : ((await catalogue.get(key(peer, protocol)))?.manifest ?? null);
		if (!manifest && (fetch || refresh)) {
			manifest = await fetchManifest(peer, protocol).catch(() => null);
		}
		return limitsFrom(manifest);
	}

	/** @param {any} manifest @returns {import('./protocol.js').MessageLimits} */
	function limitsFrom(manifest) {
		const stated = statedLimits(manifest);
		return {
			request: Math.min(own.request, stated.request),
			response: Math.min(own.response, stated.response)
		};
	}

	/** @param {any} res */
	function pairResult(res) {
		const p = res.pair;
		if (!p) throw new UcepError('INTERNAL', 'no pairing answer');
		return p;
	}

	/**
	 * Keep a grant that belongs to this node's PeerId, of a provider that does not offer sign-in.
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {any} p the GRANTED PairResponse
	 */
	async function keepGrant(peer, extensionId, p) {
		/** @type {PeerGrant} */
		const g = {
			providerPeerId: peer,
			extensionId,
			grantId: p.grantId,
			scopes: p.scopes,
			expiresAt: Number(p.expiresAt ?? 0n)
		};
		await grants.set(grantKey(peer, extensionId), g);
		return g;
	}

	/** @param {number} ms @param {AbortSignal} [signal] ends the wait, with its reason */
	async function wait(ms, signal) {
		/** @type {any} */ let timer;
		const over = new Promise((resolve) => {
			timer = setTimeout(resolve, ms);
		});
		await until(over, signal).finally(() => clearTimeout(timer));
	}

	/**
	 * Dial a peer and wait until identify has told its protocols.
	 *
	 * @param {string} peer
	 * @param {string[]} addrs
	 * @returns {Promise<{ connection: import('@libp2p/interface').Connection, protocols: string[] }>}
	 */
	async function dialIdentified(peer, addrs) {
		const id = peerIdFromString(peer);
		/** @type {(protocols: string[]) => void} */
		let resolve = () => {};
		/** @type {Promise<string[]>} */
		const identified = new Promise((r) => (resolve = r));
		/** @param {CustomEvent<import('@libp2p/interface').IdentifyResult>} evt */
		const listener = (evt) => {
			if (evt.detail.peerId.equals(id)) resolve(evt.detail.protocols);
		};
		libp2p.addEventListener('peer:identify', listener);
		try {
			const connection =
				reuse(id, addrs) ?? (await dialSoonest(id, addrs, AbortSignal.timeout(TIMEOUTS.online)));
			// What the peer store knows counts only once it names an extension:
			// libp2p records `/ipfs/id/1.0.0` as soon as it opens the identify
			// stream, long before identify has answered. Over a relay with real
			// latency, reading that meant UNKNOWN_EXTENSION for a provider that
			// serves the extension.
			const known = await libp2p.peerStore.get(id).catch(() => null);
			const protocols = known?.protocols.some((p) => parseProtocolId(p))
				? known.protocols
				: await Promise.race([
						identified,
						wait(TIMEOUTS.online).then(
							async () => (await libp2p.peerStore.get(id).catch(() => null))?.protocols ?? []
						)
					]);
			await seen(peer, protocols);
			return { connection, protocols };
		} finally {
			libp2p.removeEventListener('peer:identify', listener);
		}
	}

	// ------------------------------------------------------------ signing in (ucep-auth.md §6)

	const statements = createStatements({
		did: boundDid,
		peerId: () => libp2p.peerId.toString(),
		sign: signStatement,
		store: store.statements,
		seconds: statementSeconds,
		now
	});

	const signing = createSignIn({
		libp2p,
		grants,
		statements,
		did: boundDid,
		connect,
		protocolAt: async (peer, addrs, extensionId, version) => {
			try {
				return await protocolOf(peer, extensionId, version);
			} catch {
				// Not met on this run yet: the grant's record says where it was.
				await dialIdentified(peer, addrs);
				return protocolOf(peer, extensionId, version);
			}
		},
		send: exchangeOn,
		emit: (type, detail) => events.dispatchEvent(new CustomEvent(type, { detail })),
		pauseMs: signInPauseMs,
		now
	});

	/**
	 * Run something on a connection whose peer proved a grant with a secret, and again on another
	 * one when nothing was sent, or when the connection turned out to hold no session.
	 *
	 * @template T
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {{ grantId?: string, version?: string, signal?: AbortSignal }} options
	 * @param {(at: import('./consumer-sign-in.js').At, last: boolean) => Promise<T | typeof AGAIN>} run
	 * @returns {Promise<T>}
	 */
	async function withProvider(peer, extensionId, { grantId, version, signal }, run) {
		/** @type {Map<string, unknown>} */
		const refusals = new Map();
		/** @type {Map<string, number>} */
		const waited = new Map();
		for (let attempt = 0; ; attempt++) {
			const last = attempt + 1 >= signing.TRIES;
			const at = await signing.reach(peer, extensionId, {
				grantId,
				version,
				signal,
				refusals,
				waited
			});
			try {
				const result = await run(at, last);
				if (result !== AGAIN) return /** @type {T} */ (result);
			} catch (error) {
				signal?.throwIfAborted();
				if (error instanceof NotSent) {
					if (last) throw error.cause;
					await signing.pause(attempt, signal);
				} else if (error instanceof UcepError && error.signIn?.proved === false && !last) {
					// It proved the grant before and does not now: its other addresses, and what
					// the store holds by now.
					refusals.set(`${at.grant.grantId}|${at.peerId}`, error);
				} else throw error;
			}
		}
	}

	/**
	 * The manifest as the provider's word: fetched on a connection on which it proved the grant
	 * (ucep-auth.md §6.3). Null when it cannot be had.
	 *
	 * @param {import('./consumer-sign-in.js').At} at
	 * @param {{ refresh?: boolean }} [options]
	 */
	async function provedManifest({ peerId, protocol, connection }, { refresh = false } = {}) {
		const entry = await catalogue.get(key(peerId, protocol));
		if (!refresh && entry?.manifest && entry.manifestProved) return entry.manifest;
		return fetchManifest(peerId, protocol, connection).catch(() => null);
	}

	/** @param {any} res @param {string} requestId */
	function commandAnswer(res, requestId) {
		const c = res.command;
		if (!c || c.requestId !== requestId) {
			throw new UcepError('INTERNAL', 'answer to another request');
		}
		return c;
	}

	/**
	 * A command to a provider of which this consumer holds a grant with a secret: nothing of it is
	 * sent before the peer proved the grant on this very connection, also not a public command and
	 * whatever a manifest says; one with a scope only after signing in there (ucep-auth.md §6.3,
	 * §6.4).
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {any} request
	 * @param {{ grantId?: string, version?: string, signal?: AbortSignal }} options
	 */
	function callProved(peer, extensionId, request, options) {
		const { command, requestId } = request.command;
		const { signal } = options;
		let scoped = false;
		return withProvider(peer, extensionId, options, async (at, last) => {
			let manifest = await provedManifest(at);
			// Only whether to sign in at once or when the provider asks for it. On a connection
			// that is signed in to another grant always at once: the provider would run the
			// command under that one.
			const { session: before } = at.state;
			scoped ||= before !== null && before.grantId !== at.grant.grantId;
			scoped ||= Boolean(
				manifest?.commands?.find((/** @type {any} */ c) => c.name === command)?.scope
			);
			const size = ext.Request.encode(request).length;
			if (size > limitsFrom(manifest).request && own.request > limitsFrom(manifest).request) {
				manifest = await provedManifest(at, { refresh: true });
			}
			// More than this connection carries, and nothing of it has been sent: on the direct one
			// the provider proves the grant first, as on any other.
			const tooLarge = size > LIMITS.request && isLimited(at.connection);
			if (tooLarge && !last && (await directCame(at.connection.remotePeer))) return AGAIN;
			/** @type {import('./consumer-sign-in.js').ConnectionState['session']} */
			let session = null;
			const send = () => {
				({ session } = at.state);
				return exchangeOn(at.connection, at.protocol, request, {
					limits: limitsFrom(manifest),
					...(signal ? { signal } : {})
				});
			};
			const res = await (scoped ? signing.underSession(at, signal, send) : send());
			const answer = commandAnswer(res, requestId);
			const code = answer.success ? '' : errorCodeOf(answer.errorCode);
			if (code === 'PAIRING_REQUIRED' && !last) {
				// This connection holds no session, or not any more. That answer ran nothing, so
				// the consumer signs in and sends the same request again (§6.4).
				if (at.state.session === session) at.state.session = null;
				scoped = true;
				return AGAIN;
			}
			if (code === 'GRANT_EXPIRED') throw signing.expired(at.grant, at.peerId);
			return answer;
		});
	}

	// ---------------------------------------------------------------------- pairing

	/**
	 * What this pairing meets, before it starts: whether the provider offers sign-in, and, when it
	 * does, that this consumer can make a statement. The first statement is made here, before the
	 * PairRequest, so that a consumer that cannot sign in finds out before it pairs (§6.4).
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {any} manifest
	 * @returns {Promise<boolean>} whether the provider offers sign-in
	 */
	async function offersSignIn(peer, extensionId, manifest) {
		if (manifest?.signIn) {
			if (!canSignIn) {
				throw new UcepError(
					'PAIRING_DISABLED',
					'this provider offers sign-in: set the options `did`, `signDid` and `signStatement`'
				);
			}
			await statements.get();
			return true;
		}
		// A provider that offers sign-in does not go back (§6.1). A manifest that says so at the
		// address of a grant with a secret may be another peer's.
		if (manifest && (await signing.heldFor(peer, extensionId)).length) {
			throw new UcepError(
				'PAIRING_DISABLED',
				'this app holds a grant to sign in to at this address, and the manifest there offers no sign-in'
			);
		}
		return false;
	}

	/**
	 * The grant a pairing names, to take its place (ucep-auth.md §5.3).
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {string | false | undefined} replace the app's choice; undefined: the one grant this
	 *   consumer holds for this address, when there is exactly one
	 * @param {{ inBand: boolean, offered: boolean }} how in-band, a grant is named only at the PeerId
	 *   it was paired at; `offered`: the provider offers sign-in, or it knows no grant to replace
	 * @returns {Promise<StoredSignInGrant | null>}
	 */
	async function grantToReplace(peer, extensionId, replace, { inBand, offered }) {
		if (replace === false || (replace === undefined && !offered)) return null;
		if (!offered) {
			throw new UcepError('REPLACE_REFUSED', 'this provider does not offer sign-in');
		}
		const bound = boundDid();
		if (replace !== undefined) {
			const g = await signing.held(replace);
			if (!g || g.extensionId !== extensionId) {
				throw new UcepError('REPLACE_REFUSED', 'this app holds no such grant to sign in to');
			}
			if (g.did !== bound) {
				throw new UcepError('REPLACE_REFUSED', 'the grant binds another DID than this pairing');
			}
			if (inBand && g.pairedPeerId !== peer) {
				throw new UcepError(
					'REPLACE_REFUSED',
					'at another address than the one it was paired at, a grant is named through an invitation only'
				);
			}
			return g;
		}
		const own = (await signing.heldFor(peer, extensionId)).filter(
			(g) => g.did === bound && (!inBand || g.pairedPeerId === peer)
		);
		return own.length === 1 ? own[0] : null;
	}

	/** @param {StoredSignInGrant | null} named @param {Uint8Array} transcript of this pairing */
	const replaceFields = async (named, transcript) =>
		named
			? {
					replaceGrantId: named.grantId,
					replaceProof: await replaceProof(fromHex(named.secretHex), transcript)
				}
			: {};

	/**
	 * A signal that aborts `ms` after another one did.
	 *
	 * @param {AbortSignal | undefined} signal @param {number} ms
	 */
	function shortlyAfter(signal, ms) {
		if (!signal) return { signal: undefined, clear: () => {} };
		const later = new AbortController();
		/** @type {any} */ let timer;
		const begin = () => (timer = setTimeout(() => later.abort(signal.reason), ms));
		signal.addEventListener('abort', begin, { once: true });
		const clear = () => {
			clearTimeout(timer);
			signal.removeEventListener('abort', begin);
		};
		return { signal: later.signal, clear };
	}

	/**
	 * Send the PairRequest, and the same one again after each PENDING, until it is decided.
	 *
	 * A provider that offers sign-in makes the grant when this fetches it, and keeps the approval for
	 * 2 minutes (ucep-auth.md §2.1). This cannot know when the human approved, so there it asks until
	 * it is answered, also when a stream or a connection broke in between (§5).
	 *
	 * `signal` ends it between two requests. One that is on its way has a moment more: when it brings
	 * the grant, the provider has made that already and ended the one it replaces, so to throw it away
	 * would lose both.
	 *
	 * @param {string} peer
	 * @param {string} protocol
	 * @param {any} request
	 * @param {{ timeoutMs: number, askUntil: number | null, signal?: AbortSignal, onPending?: () => void }} options
	 *   `askUntil`: ms, when this gives up while nobody answers; null at a provider that does not offer
	 *   sign-in, where a lost answer is lost and `timeoutMs` holds
	 * @returns {Promise<any>} the GRANTED
	 */
	async function decided(peer, protocol, request, { timeoutMs, askUntil, signal, onPending }) {
		const waitUntil = now() + timeoutMs;
		let lost = 0;
		for (;;) {
			signal?.throwIfAborted();
			/** @type {any} */ let p;
			const last = shortlyAfter(signal, TIMEOUTS.lastAnswer);
			try {
				const limit = both(last.signal, AbortSignal.timeout(TIMEOUTS.answer));
				p = pairResult(await exchange(peer, protocol, request, { signal: limit }));
				lost = 0;
			} catch (error) {
				signal?.throwIfAborted();
				if (askUntil === null || error instanceof UcepError || now() >= askUntil) throw error;
				await wait(Math.min(signInPauseMs * ++lost, MAX_ASK_PAUSE_MS), signal);
				continue;
			} finally {
				last.clear();
			}
			if (p.status === 'GRANTED') return p;
			signal?.throwIfAborted();
			if (p.status !== 'PENDING') {
				const code = errorCodeOf(p.errorCode, 'PAIRING_DENIED');
				throw new UcepError(code, p.error || code);
			}
			onPending?.();
			const pause = Number(p.retryAfterMs || 1000n);
			if (askUntil === null && now() > waitUntil) {
				throw new UcepError('PAIRING_UNKNOWN', 'no answer in time');
			}
			await wait(askUntil === null ? pause : Math.min(pause, MAX_ASK_PAUSE_MS), signal);
		}
	}

	/**
	 * Keep what a pairing granted: a grant to sign in to when it came with a secret.
	 *
	 * @param {object} g
	 * @param {string} g.peer
	 * @param {string} g.extensionId
	 * @param {any} g.p the GRANTED PairResponse
	 * @param {boolean} g.offered the provider offers sign-in
	 * @param {StoredSignInGrant | null} g.named
	 * @param {Uint8Array} g.transcript
	 * @param {string[]} [g.addrs]
	 * @param {boolean} [g.copied] the secret of `named` may have been copied (§5.3)
	 * @returns {Promise<Paired>}
	 */
	async function keep({ peer, extensionId, p, offered, named, transcript, addrs = [], copied }) {
		const secret = p.grantSecret;
		if (!secret?.length && !offered && !(await signing.heldFor(peer, extensionId)).length) {
			return keepGrant(peer, extensionId, p);
		}
		// A GRANTED without a secret of 32 bytes is no grant here (§2.1), and neither is one that
		// takes the id of a grant this consumer holds.
		const taken = isId(p.grantId) && (await signing.held(p.grantId));
		if (!canSignIn || secret?.length !== 32 || !isId(p.grantId) || taken) {
			throw new UcepError('INTERNAL', 'the provider granted without a secret to sign in with');
		}
		const replaced =
			named !== null &&
			(await provesReplaced({
				oldSecret: fromHex(named.secretHex),
				transcript,
				newGrantId: p.grantId,
				proof: p.replacedProof
			}));
		const at = now();
		// The addresses of the grant it replaces stay with it, the former ones too. They were its
		// provider's, and at an address this consumer knows nothing is sent before the peer there
		// proved the grant. Where the old secret may have been copied, one of them may be the
		// copier's: then all but this one become former ones.
		const old = replaced ? named.addresses.filter((a) => a.peerId !== peer) : [];
		const before = replaced ? named.addresses.find((a) => a.peerId === peer) : undefined;
		const former = replaced ? named.formerPeerIds.filter((x) => x !== peer) : [];
		/** @type {StoredSignInGrant} */
		const g = {
			signIn: true,
			grantId: p.grantId,
			extensionId,
			scopes: p.scopes,
			expiresAt: Number(p.expiresAt ?? 0n),
			did: boundDid(),
			providerPeerId: peer,
			pairedPeerId: peer,
			addresses: [
				{
					peerId: peer,
					addrs: [...new Set([...addrs, ...(before?.addrs ?? [])])].slice(0, 6),
					provedAt: at,
					failingSince: 0
				},
				...(copied ? [] : old)
			],
			formerPeerIds: copied ? [...new Set([...former, ...old.map((a) => a.peerId)])] : former,
			createdAt: at,
			secretHex: toHex(secret)
		};
		await signing.add(g);
		// Only what proves the old secret back ends the old record (§5.3).
		if (replaced) {
			await signing.drop(named.grantId);
			await unproved(extensionId, [peer, ...former, ...old.map((a) => a.peerId)]);
		}
		// A grant of the old kind is revoked by a provider that offers sign-in (§6.1).
		await grants.delete(grantKey(peer, extensionId));
		return {
			.../** @type {SignInGrant} */ (shownGrant(g)),
			...(named ? (replaced ? { replaced: named.grantId } : { keptBeside: named.grantId }) : {})
		};
	}

	/**
	 * What a peer proved under a secret that was replaced does not count any more (§5.3): the
	 * manifests it was the provider for are fetched again, once the new grant is proved there.
	 *
	 * @param {string} extensionId @param {string[]} peers
	 */
	async function unproved(extensionId, peers) {
		for (const e of await catalogue.values()) {
			if (e.extensionId !== extensionId || !e.manifestProved || !peers.includes(e.peerId)) continue;
			await catalogue.set(key(e.peerId, e.protocol), { ...e, manifestProved: false });
		}
	}

	/**
	 * Step 1 of an in-band pairing (ucep-auth.md §5.2). Which commitment holds follows from `signIn` in
	 * the manifest, so that is fetched right before, on the connection of the pairing: one from
	 * earlier may be out of date, also after the user was asked for a statement in between.
	 *
	 * @param {string} peer @param {string} protocol
	 * @param {boolean} offered what the commitment was made for
	 * @param {any} request
	 */
	async function commit(peer, protocol, offered, request) {
		// It commits to `nonceC` alone; a provider that offers sign-in refuses it before that.
		if (!canSignIn) return exchange(peer, protocol, request);
		for (let last = false; ; last = true) {
			const connection = await connect(peer, [], AbortSignal.timeout(TIMEOUTS.answer));
			try {
				const manifest = await fetchManifest(peer, protocol, connection);
				if (Boolean(manifest.signIn) !== offered) {
					throw new UcepError(
						'PAIRING_DISABLED',
						'the provider began or stopped to offer sign-in just now: pair again'
					);
				}
				return await exchangeOn(connection, protocol, request);
			} catch (error) {
				// Nothing was sent there: once more, on the connection there is then.
				if (!(error instanceof NotSent)) throw error;
				if (last) throw error.cause;
			}
		}
	}

	/**
	 * Pair in-band (ucep-auth.md §5.2). Show the code `onCode` receives,
	 * large; the provider's human compares or types it.
	 *
	 * @param {string} peer
	 * @param {string} extensionId
	 * @param {{ scopes: string[], onCode: (sas: string) => void, timeoutMs?: number, signal?: AbortSignal, replace?: string | false }} options
	 *   `timeoutMs`, `signal`: as with an invitation
	 *   `replace`: as with an invitation, but a grant is named only at the PeerId at which it was
	 *   paired; elsewhere it takes an invitation (§5.3). After a pairing that failed this starts no
	 *   other one: the app's user does (§5.2 step 3).
	 * @returns {Promise<Paired>}
	 */
	async function pairInBand(
		peer,
		extensionId,
		{ scopes, onCode, timeoutMs = 120_000, signal, replace }
	) {
		const bound = boundDid();
		const protocol = await protocolOf(peer, extensionId);
		// What the provider says now: it may have begun to offer sign-in since it was met.
		const manifest = canSignIn ? await until(fetchManifest(peer, protocol), signal) : null;
		const offered = await offersSignIn(peer, extensionId, manifest);
		const named = await grantToReplace(peer, extensionId, replace, { inBand: true, offered });
		const nonceC = randomBytes(32);
		const first = pairResult(
			await commit(peer, protocol, offered, {
				pair: {
					extensionId,
					scopes,
					label,
					commitment: await inBandCommitment({ nonceC, did: bound, signIn: offered }),
					timestamp: BigInt(now()),
					signIn: canSignIn
				}
			})
		);
		if (first.status !== 'PENDING' || !first.pairingId || !first.nonce?.length) {
			const code = errorCodeOf(first.errorCode, 'PAIRING_DENIED');
			throw new UcepError(code, first.error || code);
		}
		const askUntil = offered ? now() + ASK_IN_BAND_MS : null;
		const transcript = inBandTranscript({
			extensionId,
			pairingId: first.pairingId,
			providerPeerId: peer,
			consumerPeerId: libp2p.peerId.toString(),
			scopes,
			did: bound,
			nonceC,
			nonceP: first.nonce
		});
		const hash = await transcriptHash(transcript);
		// Whoever ended it is asked for no signature.
		signal?.throwIfAborted();
		const reveal = {
			pair: {
				extensionId,
				pairingId: first.pairingId,
				scopes,
				label,
				nonce: nonceC,
				did: bound,
				didProof: bound && signDid ? await signDid(hash) : undefined,
				timestamp: BigInt(now()),
				signIn: canSignIn,
				...(await replaceFields(named, transcript))
			}
		};
		onCode(shortAuthString(hash));
		const p = await decided(peer, protocol, reveal, { timeoutMs, askUntil, signal });
		return keep({ peer, extensionId, p, offered, named, transcript });
	}

	return {
		events,

		async start() {
			libp2p.addEventListener('peer:identify', onIdentify);
			libp2p.addEventListener('peer:update', onUpdate);
			libp2p.addEventListener('peer:disconnect', onDisconnect);
			// Peers identified before we listened (§4, step 1).
			for (const connection of libp2p.getConnections()) {
				const peer = await libp2p.peerStore.get(connection.remotePeer).catch(() => null);
				if (peer) await seen(peer.id.toString(), peer.protocols);
			}
		},

		async stop() {
			libp2p.removeEventListener('peer:identify', onIdentify);
			libp2p.removeEventListener('peer:update', onUpdate);
			libp2p.removeEventListener('peer:disconnect', onDisconnect);
			for (const { stop } of upgrades.values()) stop();
		},

		/** @returns {Promise<CatalogueEntry[]>} */
		catalogue: () => catalogue.values(),

		/** @param {string} peer @param {string} protocol */
		fetchManifest: (peer, protocol) => fetchManifest(peer, protocol),

		/** The most this consumer sends and reads, its `limits` option. */
		limits: Object.freeze({ ...own }),

		/**
		 * What a call of the extension on the peer may send and read, off a
		 * limited connection: min(own, the provider's stated limits), the
		 * defaults where it states none. On a limited connection 64 KiB holds.
		 *
		 * @param {string} peer
		 * @param {string} extensionId
		 * @param {{ version?: string, fetch?: boolean, refresh?: boolean }} [options] `fetch`: ask
		 *   for the manifest when it is not known yet; `refresh`: ask for it anyway (the provider
		 *   may have restarted with other limits)
		 */
		async limitsFor(peer, extensionId, { version, fetch = true, refresh = false } = {}) {
			return limitsOf(peer, await protocolOf(peer, extensionId, version), { fetch, refresh });
		},

		/**
		 * "Add by PeerId or link" (ucep.md §4.2): dial, identify, list what the
		 * provider serves. Nothing is installed or paired.
		 *
		 * @param {string} text a PeerId, a multiaddr or a provider link
		 */
		async addProvider(text) {
			const { peerId, addrs, extensionIds } = parseProviderInput(text);
			try {
				await dialIdentified(peerId, addrs);
			} catch {
				return { peerId, reachable: false, extensions: [] };
			}
			const extensions = (await catalogue.values()).filter(
				(e) => e.peerId === peerId && (!extensionIds.length || extensionIds.includes(e.extensionId))
			);
			return { peerId, reachable: true, extensions };
		},

		/**
		 * Is the provider online now? Dials and asks for the manifest; at most
		 * once a minute per peer (ucep.md §4.1).
		 *
		 * @param {string} peer
		 * @param {string} protocol
		 */
		async check(peer, protocol) {
			const last = checked.get(peer) ?? 0;
			const entry = await catalogue.get(key(peer, protocol));
			if (now() - last < CHECK_INTERVAL_MS) return entry?.status ?? 'unknown';
			checked.set(peer, now());
			try {
				await exchange(
					peer,
					protocol,
					{ manifest: { timestamp: BigInt(now()) } },
					{
						signal: AbortSignal.timeout(TIMEOUTS.online)
					}
				);
				if (entry)
					await catalogue.set(key(peer, protocol), { ...entry, status: 'online', lastSeen: now() });
				changed();
				return 'online';
			} catch {
				if (entry) await catalogue.set(key(peer, protocol), { ...entry, status: 'offline' });
				changed();
				return 'offline';
			}
		},

		/**
		 * Call a command. Arguments as an object go as argsJson, as an array as
		 * 0.1-style args. Throws UcepError with the provider's code.
		 *
		 * With a grant that has a secret for this address the consumer checks first that the peer
		 * there proves it, and signs in on the connection the command runs on (ucep-auth.md §6.3,
		 * §6.4). That may ask for the statement of the day, once. When the provider is not at
		 * `peer`, the grant's other addresses are tried. What failed about it is in `error.signIn`.
		 *
		 * @param {string} peer
		 * @param {string} extensionId
		 * @param {string} command
		 * @param {Record<string, unknown> | string[]} [args]
		 * @param {{ requestId?: string, version?: string, signal?: AbortSignal, grantId?: string }} [options]
		 *   `signal`: how long this call may take; without it TIMEOUTS.answer for each request.
		 *   `grantId`: which grant to sign in to, when there are several for this address; without
		 *   it the newest that the peer there proves
		 */
		async call(peer, extensionId, command, args = {}, options = {}) {
			const { requestId, version, signal, grantId } = options;
			const id = requestId ?? toBase64url(randomBytes(16));
			const request = {
				command: {
					requestId: id,
					extensionId,
					command,
					args: Array.isArray(args) ? args : [],
					argsJson: Array.isArray(args) ? undefined : JSON.stringify(args),
					timestamp: BigInt(now())
				}
			};
			const signsIn = (await signing.heldFor(peer, extensionId, grantId)).length > 0;
			if (grantId && !signsIn) {
				throw new UcepError('PAIRING_REQUIRED', 'no such grant to sign in to at this address');
			}
			if (signsIn) {
				return resultOf(await callProved(peer, extensionId, request, { grantId, version, signal }));
			}
			const protocol = await protocolOf(peer, extensionId, version);
			// The limits come from the catalogue's manifest. It is asked for when
			// the catalogue has none and the consumer would read more than the
			// default, and again when the request needs more than the copy allows
			// and the consumer would send more: the provider may have raised them.
			const size = ext.Request.encode(request).length;
			let limits = await limitsOf(peer, protocol, { fetch: own.response > LIMITS.response });
			if (size > limits.request && own.request > limits.request) {
				limits = await limitsOf(peer, protocol, { refresh: true });
			}
			const res = await exchange(peer, protocol, request, {
				limits,
				...(signal ? { signal } : {})
			});
			return resultOf(commandAnswer(res, id));
		},

		/**
		 * Pair with an invitation (ucep-auth.md §5.1). `onCode` gets the SAS when
		 * the provider's human confirms.
		 *
		 * At a provider that offers sign-in the grant comes with a secret. The first statement is
		 * made before the PairRequest, so a passkey is asked twice around a first pairing: for the
		 * statement and for the binding (§6.4).
		 *
		 * @param {string} text the invitation URI or link
		 * @param {{ scopes?: string[], onCode?: (sas: string) => void, timeoutMs?: number, signal?: AbortSignal, replace?: string | false, copied?: boolean }} [options]
		 *   `signal`: for the app's user to end the pairing; what the provider's human approves after
		 *   that is not fetched, and nothing is granted.
		 *   `timeoutMs`: how long to wait for the human at a provider that does not offer sign-in. At
		 *   one that does, this asks until it is answered; when nobody answers, until 4 minutes after
		 *   the invitation's end, in-band until 6 minutes after the start (ucep-auth.md §5).
		 *   `replace`: the `grantId` of a grant to sign in to that this pairing takes the place of
		 *   (§5.3), for more scopes, a later expiry or a new secret; the provider's human confirms
		 *   it. Without it: the one such grant this consumer holds for the invitation's PeerId.
		 *   `false`: name none. When the provider refuses the named grant this throws
		 *   `REPLACE_REFUSED`, and the app may offer its user to pair without it.
		 *   `copied`: the secret of the grant this pairing replaces may have been copied, and one of
		 *   its addresses may be the copier's. Nothing is sent to them any more: the new grant keeps
		 *   the invitation's PeerId alone, and `addGrantAddress` adds another one again (§5.3)
		 * @returns {Promise<Paired>}
		 */
		async pairWithInvitation(
			text,
			{ scopes, onCode, timeoutMs = 120_000, signal, replace, copied = false } = {}
		) {
			const inv = parseInvitation(text);
			if (Math.floor(now() / 1000) > inv.expiresAt) throw new UcepError('INVITATION_EXPIRED');
			const bound = boundDid();
			const requested = scopes ?? inv.scopes;
			const dialled = dialIdentified(inv.providerPeerId, inv.addrs);
			const { connection, protocols } = await until(dialled, signal);
			// Only the peer the invitation names (§5.1, step 2).
			if (connection.remotePeer.toString() !== inv.providerPeerId) {
				throw new UcepError('PAIRING_PROOF_INVALID', 'another peer answered');
			}
			const peer = inv.providerPeerId;
			const { extensionId } = inv;
			const protocol = protocols.find((p) => parseProtocolId(p)?.extensionId === extensionId);
			if (!protocol) throw new UcepError('UNKNOWN_EXTENSION');
			const manifest = await until(
				fetchManifest(peer, protocol).catch(() => null),
				signal
			);
			if (
				manifest &&
				(manifest.ucepVersion < PAIRING_SINCE || !manifest.pairingModes.includes('INVITATION'))
			) {
				throw new UcepError('PAIRING_DISABLED');
			}
			const offered = await offersSignIn(peer, extensionId, manifest);
			const named = await grantToReplace(peer, extensionId, replace, { inBand: false, offered });
			if (copied && !named) {
				throw new UcepError('REPLACE_REFUSED', 'say in `replace` which grant may have been copied');
			}
			const transcript = invitationTranscript({
				extensionId,
				invitationId: inv.invitationId,
				providerPeerId: peer,
				consumerPeerId: libp2p.peerId.toString(),
				scopes: requested,
				did: bound
			});
			const hash = await transcriptHash(transcript);
			// Whoever ended it is asked for no signature.
			signal?.throwIfAborted();
			const pair = {
				extensionId,
				invitationId: inv.invitationId,
				scopes: requested,
				proof: await pairingProof(inv.secret, transcript),
				label,
				did: bound,
				didProof: bound && signDid ? await signDid(hash) : undefined,
				timestamp: BigInt(now()),
				signIn: canSignIn,
				...(await replaceFields(named, transcript))
			};
			let told = false;
			const options = {
				timeoutMs,
				// Not by the invitation's end alone: the clocks of two devices differ.
				askUntil: offered
					? Math.max(inv.expiresAt * 1000 + ASK_PAST_INVITATION_MS, now() + ASK_IN_BAND_MS)
					: null,
				signal,
				onPending: () => {
					if (!told) onCode?.(shortAuthString(hash));
					told = true;
				}
			};
			const p = await decided(peer, protocol, { pair }, options);
			const { addrs } = inv;
			return keep({ peer, extensionId, p, offered, named, transcript, addrs, copied });
		},

		pairInBand,

		/**
		 * End a pairing at the provider, and drop the grant here. A grant with a secret is ended on
		 * a connection that signed in to it (ucep-auth.md §8), and stays here when the provider did
		 * not end it: `forgetGrant` drops it all the same. So it is with a grant that has expired:
		 * nobody can sign in to it, and this rejects with `GRANT_EXPIRED`.
		 *
		 * @param {string} peer @param {string} extensionId
		 * @param {{ grantId?: string, signal?: AbortSignal }} [options] `grantId`: which one, when
		 *   there are several to sign in to for this address
		 */
		async unpair(peer, extensionId, { grantId, signal } = {}) {
			const [held] = await signing.heldFor(peer, extensionId, grantId);
			if (held) {
				return withProvider(
					peer,
					extensionId,
					{ grantId: held.grantId, signal },
					async (at, last) => {
						/** @type {import('./consumer-sign-in.js').ConnectionState['session']} */
						let session = null;
						const res = await signing.underSession(at, signal, () => {
							({ session } = at.state);
							return exchangeOn(
								at.connection,
								at.protocol,
								{ unpair: { grantId: held.grantId, timestamp: BigInt(now()) } },
								signal ? { signal } : {}
							);
						});
						if (res.unpair?.success) {
							await signing.drop(held.grantId);
							return true;
						}
						if (last) return false;
						// The session may have ended meanwhile.
						if (at.state.session === session) at.state.session = null;
						return AGAIN;
					}
				);
			}
			const g = await grants.get(grantKey(peer, extensionId));
			if (!g || (grantId && g.grantId !== grantId)) return false;
			const protocol = await protocolOf(peer, extensionId);
			const res = await exchange(peer, protocol, {
				unpair: { grantId: g.grantId, timestamp: BigInt(now()) }
			});
			await grants.delete(grantKey(peer, extensionId));
			return Boolean(res.unpair?.success);
		},

		/**
		 * The grants this consumer holds, of both kinds. Those to sign in to have `signIn: true`;
		 * their secrets stay in the store.
		 *
		 * @returns {Promise<ConsumerGrant[]>}
		 */
		grants: async () => [
			...(await signing.all()).map(shownGrant),
			...(await grants.values()).filter((g) => g.grantId && !hasSecret(g))
		],

		/**
		 * Drop a grant on this side only, for example when its provider did not prove it any more
		 * and the user removes the integration. It stays in the provider's list.
		 *
		 * @param {string} grantId
		 * @returns {Promise<boolean>} whether there was one
		 */
		async forgetGrant(grantId) {
			if (await signing.held(grantId)) {
				await signing.drop(grantId);
				return true;
			}
			const g = (await grants.values()).find((x) => x.grantId === grantId && !hasSecret(x));
			if (!g) return false;
			await grants.delete(grantKey(g.providerPeerId, g.extensionId));
			return true;
		},

		/**
		 * Whether this consumer can sign in: `did`, `signDid` and `signStatement` are set. A
		 * provider that offers sign-in refuses the pairing of one that cannot.
		 */
		canSignIn,

		/**
		 * Make the statement of the day now, when there is none: for an app that wants the passkey
		 * prompt at a moment of its choice, as a browser may ask for a click before one. Calls that
		 * need a statement make one themselves otherwise.
		 *
		 * @param {{ signal?: AbortSignal }} [options]
		 * @returns {Promise<{ expiresAt: number }>} its end, Unix seconds
		 */
		async prepareSignIn({ signal } = {}) {
			const { expiresAt } = await statements.get({ signal });
			return { expiresAt };
		},

		/**
		 * The end of the statement there is, Unix seconds, or null: then the next call that signs
		 * in asks for one. Nobody is asked by this.
		 *
		 * @returns {Promise<{ expiresAt: number } | null>}
		 */
		async signInReady() {
			const s = await statements.kept();
			return s && { expiresAt: s.expiresAt };
		},

		/** Drop the statement of the day: the next call that signs in asks for a new one. */
		forgetStatement: () => statements.forget(),

		/**
		 * Sign in now, on the connection the next call would use, without a command.
		 *
		 * @param {string} peer
		 * @param {string} extensionId
		 * @param {{ grantId?: string, version?: string, signal?: AbortSignal }} [options]
		 * @returns {Promise<{ grantId: string, peerId: string, endsAt: number }>} `peerId`: where
		 *   the provider is; `endsAt`: Unix seconds
		 */
		async signIn(peer, extensionId, options = {}) {
			return withProvider(peer, extensionId, options, async (at) => {
				await signing.openSession(at, options.signal);
				return {
					grantId: at.grant.grantId,
					peerId: at.peerId,
					endsAt: at.state.session?.endsAt ?? 0
				};
			});
		},

		/**
		 * The connections that are signed in, as far as this consumer knows: a provider may have
		 * ended a session meanwhile, and the next call signs in again then.
		 *
		 * @returns {{ grantId: string, peerId: string, endsAt: number, limited: boolean }[]}
		 */
		sessions: () => signing.sessions(),

		/**
		 * Another address of a grant's provider (ucep-auth.md §6.5), from a new provider link its
		 * user was given: the provider there proves this one grant, and the address is kept beside
		 * those there were. No new pairing. Throws SIGN_IN_FAILED when the app there does not.
		 *
		 * @param {string} grantId
		 * @param {string} text a PeerId, a multiaddr or a provider link
		 * @param {{ version?: string, signal?: AbortSignal }} [options]
		 * @returns {Promise<SignInGrant>}
		 */
		async addGrantAddress(grantId, text, { version, signal } = {}) {
			const grant = await signing.held(grantId);
			if (!grant) throw new UcepError('PAIRING_REQUIRED', 'no such grant to sign in to');
			const { peerId, addrs } = parseProviderInput(text);
			const at = await signing.reachAt(grant, { peerId, addrs }, { version, signal });
			await signing.noteProved(grantId, at.connection, addrs);
			return /** @type {SignInGrant} */ (shownGrant((await signing.held(grantId)) ?? grant));
		},

		/**
		 * Remove an address of a grant, on its user's word. The last one stays: `forgetGrant` drops
		 * the grant.
		 *
		 * @param {string} grantId @param {string} peerId
		 * @returns {Promise<boolean>}
		 */
		removeGrantAddress: (grantId, peerId) => signing.removeAddress(grantId, peerId)
	};
}
