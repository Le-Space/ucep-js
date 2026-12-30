// SPDX-License-Identifier: MIT
// The provider: offers one extension on a libp2p node (ucep.md), with
// pairing, grants and scopes (ucep-auth.md).
//
//   const provider = createProvider({ libp2p, manifest, commands })
//   await provider.start()
//   const { uri } = await provider.createInvitation({ scopes: ['invoice:document:read'] })
//
// Every authorization decision uses what the connection proved, never a
// message field: the PeerId the secure channel authenticated
// (`connection.remotePeer`), or, with `signIn: true` (wire revision 3,
// ucep-auth.md §6.1), the session of the connection a command arrives on.
//
//   createProvider({ libp2p, manifest, commands, signIn: true })
//
// Then a grant has a secret and binds a DID, a consumer opens it anew on every
// connection (§6.3), and a command with a scope is served on a connection that
// signed in, whatever PeerId it has.

import { pbStream } from '@libp2p/utils';

import {
	constantTimeEqual,
	fromHex,
	randomBytes,
	sha256,
	toBase64url,
	toHex,
	utf8
} from './crypto.js';
import { refusesDid } from './did.js';
import { encodeInvitation } from './links.js';
import { ext } from './pb/messages.js';
import {
	LIMITS,
	TIMEOUTS,
	UCEP_VERSION,
	UcepError,
	isId,
	isLimited,
	isScope,
	ownLimits,
	protocolId
} from './protocol.js';
import { opensSession, provePending, provesAsk, replaces } from './sign-in.js';
import { memoryStore } from './store.js';
import {
	inBandCommitment,
	inBandTranscript,
	invitationTranscript,
	pairingProof,
	replacedProof,
	shortAuthString,
	signInTranscript,
	transcriptHash
} from './transcript.js';

const IDEMPOTENT_MS = 24 * 3600 * 1000;
const PENDING_MS = 2 * 60 * 1000;
const MAX_FAILED_PAIRINGS = 5;
/** In-band pairings started in one pairing window, whatever became of them (§5.2 step 1). */
const MAX_IN_BAND_PER_WINDOW = 10;
/** Idempotent results kept per consumer or per grant: the oldest go first. */
const MAX_DONE_PER_PEER = 256;

// Signing in (ucep-auth.md §2.1, §6.3, §6.4, §8).
/** How long the answer of a pairing that was decided is given again to its request. */
const REPEAT_MS = 2 * 60 * 1000;
/** Refused sign-in requests of a connection in a minute before it gets RATE_LIMITED. */
const MAX_REFUSED_SIGN_INS = 5;
const REFUSED_SIGN_INS_MS = 60 * 1000;
/** Live sessions of one grant, and as many pending sign-ins. */
const SESSIONS_PER_GRANT = 8;
/** Sign-ins of one grant in a minute: only those answered with GRANTED count. */
const SIGN_INS_PER_MINUTE = 30;
/** An expired grant is removed after this long, so that its secret is not kept readable for good. */
const EXPIRED_KEPT_MS = 30 * 24 * 3600 * 1000;
/** What an older consumer is told with PAIRING_DISABLED (ucep.md §10.1). */
const UPDATE_NOTICE = 'This app needs an update before it can pair here.';
/** With DID_REQUIRED for a DID whose proof no statement could have (ucep-auth.md §9). */
const PROOF_NOTICE =
	'The proof of the DID has to be of a kind that signs in here: a passkey verifies its user (userVerification "required")';

/** @param {unknown} v */
const is32 = (v) => v instanceof Uint8Array && v.length === 32;

/**
 * @typedef {object} CommandContext
 * @property {string[]} args
 * @property {Record<string, unknown> | null} argsJson
 * @property {string} peerId the caller, authenticated: with `signIn` the address of the moment, not who the caller is
 * @property {Grant | null} grant the grant the command runs under: of the connection's session with `signIn`, of the PeerId without
 * @property {string} requestId
 * @property {boolean} limited the connection is relayed with a data limit below `RELAY_BUDGET`: answers up to `LIMITS.limitedResponse`
 */

/**
 * @typedef {object} Command
 * @property {(ctx: CommandContext) => unknown | Promise<unknown>} handler returns JSON-serialisable data; throws UcepError for a known failure
 * @property {string} [scope] '' or absent: public
 * @property {string} [syntax]
 * @property {string} [description]
 * @property {boolean} [idempotent]
 * @property {object} [argsSchema] JSON Schema, published in the manifest
 * @property {object} [resultSchema]
 * @property {(argsJson: Record<string, unknown> | null, args: string[]) => boolean} [validate]
 */

/**
 * @typedef {object} Grant
 * @property {string} grantId
 * @property {string} extensionId
 * @property {string} consumerPeerId the PeerId that paired; '' for a grant with a secret, which belongs to no PeerId
 * @property {string[]} scopes
 * @property {string} label
 * @property {string} did '' when none was bound; a grant with a secret always has one
 * @property {number} createdAt ms
 * @property {number} expiresAt ms, 0 = none
 * @property {number} lastUsedAt ms
 * @property {number} [lastSignInAt] ms, 0 = never; a grant with a secret only
 * @property {string} [replaces] the grantId this grant took the place of (ucep-auth.md §5.3)
 */

/**
 * @typedef {Grant & { secretHex?: string }} StoredGrant what the grant store holds: with `signIn`
 *   also the grant's secret, 32 bytes as hex, readable (ucep-auth.md §11). It leaves the store only
 *   in the GRANTED of its pairing: not in `grants()`, not in an event, not in a handler's context.
 */

/**
 * @typedef {object} Session one connection that signed in (ucep-auth.md §6.4)
 * @property {string} grantId
 * @property {string} peerId the PeerId of that connection
 * @property {number} signedInAt ms
 * @property {number} lastUsedAt ms
 * @property {number} endsAt Unix seconds: the end of the statement it was opened with
 */

/**
 * @typedef {object} StoredInvitation
 * @property {string} invitationId
 * @property {string} secretHex
 * @property {number} expiresAt Unix seconds
 * @property {string[]} scopes
 * @property {number} failures
 * @property {'open' | 'pending' | 'used'} state
 * @property {string} [forExtension] the extension it is of, beside the fields of a grant: one store may
 *   hold both. Absent in a record an older version of this library made
 * @property {boolean} [signIn] made by a provider that offers sign-in: it holds under that rule only
 * @property {string} [pendingPeer]
 * @property {string} [pendingSas]
 * @property {string} [pendingRequest] the hash of the request that waits, as hex: only its repeat
 *   is answered, as what the human was shown is what is granted (ucep-auth.md §5.1)
 * @property {'approved' | 'denied'} [decision]
 * @property {string[]} [approvedScopes]
 * @property {number} [decidedAt] ms, with `signIn`: when the human decided
 * @property {'PAIRING_DENIED' | 'REPLACE_REFUSED'} [refused] with `signIn`: the answer that is
 *   repeated for 2 minutes from `decidedAt`
 */

/**
 * @typedef {object} PendingPairing what the provider's human is shown
 * @property {'invitation' | 'in-band'} mode
 * @property {string} id invitationId or pairingId
 * @property {string} peerId
 * @property {string} label
 * @property {string} did
 * @property {string[]} scopes
 * @property {string} sas six digits
 * @property {string} [replaces] with `signIn`: the grantId the new grant takes the place of, '' when
 *   it stands beside the others. The dialog says which grant that is (ucep-auth.md §5.3).
 */

/**
 * @param {object} init
 * @param {import('@libp2p/interface').Libp2p} init.libp2p
 * @param {{ id: string, name: string, version: string, description?: string, author?: string, publicUrl?: string, icon?: string, scopes?: { name: string, description: string }[] }} init.manifest
 * @param {Record<string, Command>} init.commands
 * @param {('INVITATION' | 'IN_BAND')[]} [init.pairingModes]
 * @param {boolean} [init.confirmInvitations] a human confirms invitation pairings too (PENDING + SAS)
 * @param {boolean} [init.requireDid] refuse a pairing that binds no DID, with DID_REQUIRED
 *   (ucep-auth.md §9), for an extension whose document requires one
 * @param {boolean} [init.signIn] offer sign-in for this extension (ucep-auth.md §6.1), off by
 *   default. Then every grant has a secret and binds a DID, commands with a scope are served on
 *   sessions only, and a consumer that cannot sign in is refused at the pairing. Grants made
 *   before are revoked at `start()`: each consumer pairs once more. There is no way back: without
 *   it, grants with a secret open nothing.
 * @param {boolean} [init.allowRawStatement] the extension's document says explicitly that a
 *   statement may be RAW (ucep-auth.md §6.2): for a consumer whose key lies in the app, such as a
 *   test consumer. Without it a statement is a passkey's assertion with the UV flag, and a pairing
 *   whose DID proof is RAW is refused with DID_REQUIRED.
 * @param {number} [init.sessionsPerGrant] live sessions of one grant (RECOMMENDED: 8)
 * @param {{ grants?: import('./store.js').KeyValue<StoredGrant>, invitations?: import('./store.js').KeyValue<StoredInvitation> }} [init.store]
 * @param {number} [init.grantLifetimeMs] 0: grants do not expire
 * @param {() => number} [init.now] ms
 * @param {Partial<import('./protocol.js').MessageLimits>} [init.limits] larger limits for this
 *   extension, stated in the manifest (ucep.md §11.1); never below the defaults. They do not hold
 *   on a limited connection, where 64 KiB does. State more only for peers admitted before the
 *   protocol (a gate of known devices): any peer that opens the stream can make the provider
 *   buffer that much.
 */
export function createProvider({
	libp2p,
	manifest,
	commands,
	pairingModes = ['INVITATION', 'IN_BAND'],
	confirmInvitations = false,
	requireDid = false,
	signIn = false,
	allowRawStatement = false,
	sessionsPerGrant = SESSIONS_PER_GRANT,
	store = {},
	grantLifetimeMs = 0,
	now = () => Date.now(),
	limits: wanted
}) {
	const protocol = protocolId(manifest.id, manifest.version);
	const limits = ownLimits(wanted, { floor: true });
	const stated =
		limits.request > LIMITS.request || limits.response > LIMITS.response
			? {
					request: limits.request > LIMITS.request ? limits.request : 0,
					response: limits.response > LIMITS.response ? limits.response : 0
				}
			: undefined;
	const scopes = manifest.scopes ?? [];
	for (const s of scopes) {
		if (!isScope(s.name, manifest.id)) throw new Error(`Scope ${s.name} is not of ${manifest.id}`);
	}
	for (const [name, c] of Object.entries(commands)) {
		if (c.scope && !scopes.some((s) => s.name === c.scope)) {
			throw new Error(`Command ${name} needs scope ${c.scope}, which the manifest does not list`);
		}
	}
	if (!Number.isSafeInteger(sessionsPerGrant) || sessionsPerGrant < 1) {
		throw new Error('sessionsPerGrant must be a whole number of at least 1');
	}
	/** @type {import('./store.js').KeyValue<StoredGrant>} */
	const grants = store.grants ?? memoryStore();
	/** @type {import('./store.js').KeyValue<StoredInvitation>} */
	const invitations = store.invitations ?? memoryStore();
	/** in-band pairings, by pairingId; never persisted (§11) */
	/** @type {Map<string, any>} */
	const inBand = new Map();
	/**
	 * owner → requestId → response, for idempotent commands. The owner is the grant a command runs
	 * under where sign-in is offered (`grant:<grantId>`), on whatever connection and from whatever
	 * PeerId, and the PeerId elsewhere and for a public command (ucep.md §7).
	 */
	/** @type {Map<string, Map<string, { at: number, response: any }>>} */
	const done = new Map();
	/** owner|requestId → the answer being made: a retry waits for it */
	/** @type {Map<string, Promise<any>>} */
	const running = new Map();
	/** Grants revoked or replaced on this run: a command still running does not write them back. */
	const revoked = new Set();
	/**
	 * grantId → the owner of its request ids, for a grant that replaced another: the two and all
	 * before them are "the same grant" (ucep-auth.md §5.3), also for a command that still runs.
	 */
	/** @type {Map<string, string>} */
	const owners = new Map();
	const ownerOf = (/** @type {string} */ grantId) => owners.get(grantId) ?? `grant:${grantId}`;
	/** Owners whose last grant was revoked: a command that still runs keeps nothing for them. */
	const ended = new Set();

	// Signing in. All of it lives in memory and ends with this process (ucep-auth.md §6.4, §11).
	/** For a grantId this provider does not hold: an HMAC all the same, under a key of its own. */
	const ownKey = randomBytes(32);
	/** connection id → the session that connection holds for this extension */
	/** @type {Map<string, Session & { grantExpiresAt: number, connection: import('@libp2p/interface').Connection }>} */
	const sessions = new Map();
	/** signInId → a sign-in whose first request was answered; oldest first */
	/** @type {Map<string, { signInId: string, connectionId: string, grantId: string, nonceC: Uint8Array, nonceP: Uint8Array, expiresAt: number }>} */
	const signIns = new Map();
	/** When a connection's sign-in requests were refused. It goes with the connection. */
	/** @type {WeakMap<import('@libp2p/interface').Connection, number[]>} */
	const signInRefusals = new WeakMap();
	/** grantId → when sign-ins were granted */
	/** @type {Map<string, number[]>} */
	const signInTimes = new Map();
	/**
	 * `inv|<invitationId>` or `inb|<pairingId>` → the answer of a pairing that was decided, for a
	 * repeat of the request that was granted (ucep-auth.md §2.1). It holds the grant's secret.
	 */
	/** @type {Map<string, { peer: string, requestHash: Uint8Array, response: any, until: number, grantId: string }>} */
	const keptAnswers = new Map();
	/** invitationId → what the pending pairing asked for, for its approval */
	/** @type {Map<string, any>} */
	const waiting = new Map();
	/** One pairing at a time per invitation, so it is used once. */
	/** @type {Map<string, Promise<unknown>>} */
	const locks = new Map();
	let windowUntil = 0;
	/** In-band pairings started since the human opened the window. */
	let startedInWindow = 0;
	const events = new EventTarget();
	const self = () => libp2p.peerId.toString();

	/**
	 * Run `fn` after every earlier call under `key` has finished.
	 *
	 * @template T
	 * @param {string} key
	 * @param {() => Promise<T>} fn
	 * @returns {Promise<T>}
	 */
	function serialized(key, fn) {
		const before = locks.get(key) ?? Promise.resolve();
		const run = before.then(fn, fn);
		const tail = run.catch(() => {});
		locks.set(key, tail);
		tail.then(() => {
			if (locks.get(key) === tail) locks.delete(key);
		});
		return run;
	}

	/** @param {string} type @param {unknown} detail */
	const emit = (type, detail) => events.dispatchEvent(new CustomEvent(type, { detail }));

	/**
	 * A grant as it leaves the provider: without its secret.
	 *
	 * @param {StoredGrant} g
	 * @returns {Grant}
	 */
	function shown(g) {
		const { secretHex: _secret, ...rest } = g;
		return rest;
	}

	/** Whether a stored grant is one a sign-in can open. @param {StoredGrant | undefined} g */
	const hasSecret = (g) => typeof g?.secretHex === 'string' && /^[0-9a-f]{64}$/.test(g.secretHex);

	/**
	 * The grant with a secret this provider holds under an id, or null: not of this extension,
	 * without a secret, revoked or replaced. Read from the store each time, so that a revocation
	 * made elsewhere (another device that shares the store) counts as soon as it is there.
	 *
	 * @param {unknown} grantId
	 * @returns {Promise<(StoredGrant & { secretHex: string }) | null>}
	 */
	async function heldGrant(grantId) {
		if (!isId(grantId)) return null;
		const g = await grants.get(/** @type {string} */ (grantId));
		if (!g || g.extensionId !== manifest.id || !hasSecret(g) || revoked.has(g.grantId)) return null;
		return /** @type {StoredGrant & { secretHex: string }} */ (g);
	}

	/**
	 * Where the use of a grant with a secret is noted: beside its record, never in it. Whoever shares
	 * the store may revoke the grant while this provider notes a use, and writing the record would
	 * bring it back, secret and all (ucep-auth.md §11.1).
	 *
	 * @param {string} grantId
	 */
	const usageKey = (grantId) => `used|${grantId}`;

	/**
	 * End what is open for a grant: it opens nothing from now on. Its request ids go too, unless
	 * another grant took its place.
	 *
	 * @param {StoredGrant} g
	 * @param {string} [reason]
	 */
	async function forget(g, reason = 'revoked') {
		revoked.add(g.grantId);
		endSessionsOf(g.grantId, reason);
		for (const [id, p] of signIns) if (p.grantId === g.grantId) signIns.delete(id);
		for (const [key, k] of keptAnswers) if (k.grantId === g.grantId) keptAnswers.delete(key);
		signInTimes.delete(g.grantId);
		if (reason !== 'replaced') {
			ended.add(ownerOf(g.grantId));
			done.delete(ownerOf(g.grantId));
		}
		await grants.delete(g.grantId);
		if (hasSecret(g)) await grants.delete(usageKey(g.grantId));
	}

	/** @param {string} connectionId @param {string} reason */
	function endSession(connectionId, reason) {
		const s = sessions.get(connectionId);
		if (!s) return;
		sessions.delete(connectionId);
		emit('session:closed', { grantId: s.grantId, peerId: s.peerId, reason });
	}

	/** @param {string} grantId @param {string} reason */
	function endSessionsOf(grantId, reason) {
		for (const [id, s] of sessions) if (s.grantId === grantId) endSession(id, reason);
	}

	/**
	 * The session a connection holds, or null: none, or one whose statement has ended.
	 *
	 * @param {import('@libp2p/interface').Connection} connection
	 */
	function sessionOf(connection) {
		const s = sessions.get(connection.id);
		if (!s) return null;
		// The session of this very connection, not of one that took its id.
		if (s.connection !== connection) return null;
		if (Math.floor(now() / 1000) > s.endsAt) {
			endSession(connection.id, 'statement');
			return null;
		}
		return s;
	}

	/** A connection closed: its session, its pending sign-in and its count go with it. */
	const onConnectionClose = (/** @type {any} */ evt) => {
		const id = evt?.detail?.id;
		if (typeof id !== 'string') return;
		endSession(id, 'closed');
		for (const [key, p] of signIns) if (p.connectionId === id) signIns.delete(key);
	};

	function manifestMessage() {
		return {
			id: manifest.id,
			name: manifest.name,
			version: manifest.version,
			description: manifest.description ?? '',
			author: manifest.author ?? '',
			publicUrl: manifest.publicUrl ?? '',
			icon: manifest.icon ?? '',
			commands: Object.entries(commands).map(([name, c]) => ({
				name,
				syntax: c.syntax ?? `/${manifest.id}-${name}`,
				description: c.description ?? '',
				scope: c.scope ?? '',
				argsSchema: c.argsSchema ? JSON.stringify(c.argsSchema) : '',
				resultSchema: c.resultSchema ? JSON.stringify(c.resultSchema) : '',
				idempotent: Boolean(c.idempotent)
			})),
			ucepVersion: UCEP_VERSION,
			pairingModes,
			scopes,
			...(stated ? { limits: stated } : {}),
			...(signIn ? { signIn: true } : {})
		};
	}

	/** Grants with a secret that have been expired for long: it is not kept readable for good (§8). */
	async function sweepExpired() {
		const all = await grants.values();
		const ids = new Set(all.map((g) => g.grantId));
		for (const { usageOf } of /** @type {any[]} */ (all)) {
			// The use of a grant that is gone, noted by another device after its revocation.
			if (usageOf && !ids.has(usageOf)) await grants.delete(usageKey(usageOf));
		}
		for (const g of all) {
			if (g.extensionId !== manifest.id || !hasSecret(g)) continue;
			if (!g.expiresAt || g.expiresAt >= now() - EXPIRED_KEPT_MS) continue;
			await forget(g, 'expired');
			emit('grant:revoked', shown(g));
		}
	}

	/**
	 * The grant that belongs to a PeerId, at a provider that does not offer sign-in. A grant with a
	 * secret is never opened by a PeerId (ucep-auth.md §2.1), also not after a provider has stopped
	 * offering sign-in.
	 *
	 * @param {string} peer
	 */
	async function grantOf(peer) {
		return (await grants.values()).find(
			(g) => g.extensionId === manifest.id && g.consumerPeerId === peer && !g.secretHex
		);
	}

	/**
	 * @param {string} peer
	 * @param {string[]} granted
	 * @param {string} label
	 * @param {string} did
	 */
	async function grant(peer, granted, label, did) {
		const old = await grantOf(peer);
		if (old) await forget(old);
		const at = now();
		/** @type {Grant} */
		const g = {
			grantId: toBase64url(randomBytes(16)),
			extensionId: manifest.id,
			consumerPeerId: peer,
			scopes: granted,
			label: label.slice(0, 64),
			did,
			createdAt: at,
			expiresAt: grantLifetimeMs ? at + grantLifetimeMs : 0,
			lastUsedAt: at
		};
		await grants.set(g.grantId, g);
		emit('pairing:granted', g);
		return g;
	}

	/**
	 * A grant with a secret (ucep-auth.md §2.1), which belongs to no PeerId. With `old` it takes
	 * that grant's place (§5.3): the old one opens nothing from then on, and what is kept per
	 * grant passes to the new one.
	 *
	 * @param {{ scopes: string[], label: string, did: string, old?: (StoredGrant & { secretHex: string }) | null, transcript: Uint8Array }} p
	 *   `transcript`: of the pairing, which `replacedProof` covers
	 * @returns {Promise<{ g: StoredGrant & { secretHex: string }, proofBack?: Uint8Array }>}
	 */
	async function grantWithSecret({ scopes: granted, label, did, old = null, transcript }) {
		const at = now();
		/** @type {StoredGrant & { secretHex: string }} */
		const g = {
			grantId: toBase64url(randomBytes(16)),
			extensionId: manifest.id,
			consumerPeerId: '',
			scopes: granted,
			label: label.slice(0, 64),
			did,
			createdAt: at,
			expiresAt: grantLifetimeMs ? at + grantLifetimeMs : 0,
			lastUsedAt: at,
			lastSignInAt: 0,
			secretHex: toHex(randomBytes(32)),
			...(old ? { replaces: old.grantId } : {})
		};
		await grants.set(g.grantId, g);
		/** @type {Uint8Array | undefined} */
		let proofBack;
		if (old) {
			proofBack = await replacedProof(fromHex(old.secretHex), transcript, g.grantId);
			// Its request ids are the new grant's as well (ucep.md §7).
			owners.set(g.grantId, ownerOf(old.grantId));
			await forget(old, 'replaced');
			emit('grant:replaced', { replaced: shown(old), grant: shown(g) });
		}
		emit('pairing:granted', shown(g));
		await sweepExpired();
		return { g, proofBack };
	}

	/** @param {StoredGrant} g @param {Uint8Array} [proofBack] `replacedProof`, for a replacement */
	const granted = (g, proofBack) => ({
		pair: {
			status: 'GRANTED',
			grantId: g.grantId,
			scopes: g.scopes,
			expiresAt: BigInt(g.expiresAt),
			...(g.secretHex ? { grantSecret: fromHex(g.secretHex) } : {}),
			...(proofBack ? { replacedProof: proofBack } : {})
		}
	});
	/** @param {string} code @param {string} [error] */
	const denied = (code, error = '') => ({ pair: { status: 'DENIED', errorCode: code, error } });
	/** @param {Record<string, unknown>} [more] */
	const pending = (more = {}) => ({ pair: { status: 'PENDING', retryAfterMs: 1000n, ...more } });

	/**
	 * What a repeat must equal (ucep-auth.md §2.1, §5.1, §5.2): the request the human was shown, in
	 * every field but `timestamp`. Null for a request that cannot be written again, which nothing
	 * repeats.
	 *
	 * @param {any} req the PairRequest
	 */
	async function pairRequestHash(req) {
		try {
			return await sha256(ext.PairRequest.encode({ ...req, timestamp: 0n }));
		} catch {
			return null;
		}
	}

	/**
	 * Keep the answer of a decided pairing, for a repeat of its request.
	 *
	 * @param {string} key
	 * @param {{ peer: string, requestHash: Uint8Array | null, response: any, grantId: string }} kept
	 * @param {number} [decidedAt] ms: the time counts from the human's decision (§2.1)
	 */
	function keepAnswer(key, kept, decidedAt = now()) {
		const at = now();
		for (const [k, v] of keptAnswers) if (v.until < at) keptAnswers.delete(k);
		if (!kept.requestHash) return;
		const entry = { ...kept, requestHash: kept.requestHash, until: decidedAt + REPEAT_MS };
		keptAnswers.set(key, entry);
		// It holds the grant's secret, so it goes when its time is over, not when somebody asks.
		const timer = /** @type {any} */ (
			setTimeout(() => {
				if (keptAnswers.get(key) === entry) keptAnswers.delete(key);
			}, entry.until - at)
		);
		timer.unref?.();
	}

	/**
	 * The kept answer, for the same PeerId and a request equal to the decided one; else null. An
	 * `invitationId` or a `pairingId` alone gets nothing.
	 *
	 * @param {string} key @param {string} peer @param {Uint8Array | null} hash of the PairRequest
	 */
	function repeatOf(key, peer, hash) {
		const kept = keptAnswers.get(key);
		if (!kept) return null;
		if (kept.until < now()) {
			keptAnswers.delete(key);
			return null;
		}
		if (!hash || kept.peer !== peer || !constantTimeEqual(kept.requestHash, hash)) return null;
		return kept.response;
	}

	/**
	 * The grant a pairing names, when the three conditions of §5.3 hold: this provider holds it, the
	 * proof verifies under its secret, and the new pairing binds its DID. Else null, with the same
	 * work done. A grant that has expired can be named.
	 *
	 * @param {unknown} grantId @param {Uint8Array} proof @param {Uint8Array} transcript @param {string} did
	 */
	async function replaceable(grantId, proof, transcript, did) {
		const old = await heldGrant(grantId);
		const ok = await replaces({
			grant: old ? { secret: fromHex(old.secretHex), did: old.did } : null,
			ownKey,
			transcript,
			proof,
			did
		});
		return ok ? old : null;
	}

	/**
	 * Run a check of a named grant together with what follows from it, one at a time per grant: of
	 * two pairings that name one grant, the first that is granted replaces it, and the other finds
	 * it gone (§5.3), and so does one whose grant is being revoked.
	 *
	 * @template T
	 * @param {unknown} grantId '' or undefined: none is named
	 * @param {() => Promise<T>} fn
	 * @returns {Promise<T>}
	 */
	const naming = (grantId, fn) =>
		signIn && isId(grantId) ? serialized(`replace|${grantId}`, fn) : fn();

	/**
	 * Whether an invitation is of this extension: several may share one store.
	 *
	 * @param {any} inv
	 */
	const ofThisExtension = (inv) =>
		inv.forExtension
			? inv.forExtension === manifest.id
			: inv.scopes.every((/** @type {string} */ s) => isScope(s, manifest.id));

	/**
	 * End a pairing with an invitation without a grant: the invitation is used up. Where sign-in is
	 * offered the refusal is given again to its request for 2 minutes, since that answer can be
	 * lost too (§5.1).
	 *
	 * @param {StoredInvitation} inv
	 * @param {'PAIRING_DENIED' | 'REPLACE_REFUSED'} code
	 */
	async function refuseInvitation(inv, code) {
		waiting.delete(inv.invitationId);
		await invitations.set(inv.invitationId, {
			...inv,
			state: 'used',
			secretHex: '',
			...(signIn ? { refused: code, decidedAt: now() } : {})
		});
		return denied(code);
	}

	/** Whether what was decided at `decidedAt` is still answered. @param {number} [decidedAt] ms */
	const answered = (decidedAt = 0) => now() <= decidedAt + REPEAT_MS;

	/** @param {string} code @param {any} req the PairRequest */
	const proofNotice = (code, req) => (code === 'DID_REQUIRED' && req.did ? PROOF_NOTICE : '');

	const NOT_THERE = 'The grant this pairing names is no longer there to replace';

	/** @param {any} req the PairRequest @param {string} peer */
	async function pairWithInvitation(req, peer) {
		const inv = await invitations.get(req.invitationId);
		if (!inv || !ofThisExtension(inv)) return denied('INVITATION_UNKNOWN');
		const requestHash = await pairRequestHash(req);
		// The request of the pairing that waits, or was decided: the same PeerId, and equal in every
		// field but `timestamp`.
		const repeat =
			inv.pendingPeer === peer &&
			requestHash !== null &&
			constantTimeEqual(utf8(inv.pendingRequest ?? ''), utf8(toHex(requestHash)));
		if (inv.state === 'used') {
			// It gets its answer again, for a short time (§2.1, §5.1).
			if (signIn && inv.refused && repeat && answered(inv.decidedAt)) return denied(inv.refused);
			const again = signIn ? repeatOf(`inv|${inv.invitationId}`, peer, requestHash) : null;
			return again ?? denied('INVITATION_USED');
		}
		// Another request changes nothing about the pairing that waits, and is no failed one.
		if (inv.state === 'pending' && !repeat) return denied('INVITATION_USED');
		const late = Math.floor(now() / 1000) > inv.expiresAt;
		if (late && !inv.decision) {
			waiting.delete(inv.invitationId);
			return denied('INVITATION_EXPIRED');
		}
		// Decided, and nobody asked in time: with `signIn` within 2 minutes, also past `expiresAt`,
		// elsewhere by `expiresAt`.
		if (inv.decision && (signIn ? !answered(inv.decidedAt) : late)) {
			waiting.delete(inv.invitationId);
			await invitations.set(inv.invitationId, { ...inv, state: 'used', secretHex: '' });
			return denied('INVITATION_USED');
		}
		if (!req.scopes.every((/** @type {string} */ s) => inv.scopes.includes(s))) {
			return denied('SCOPE_NOT_OFFERED');
		}
		const transcript = invitationTranscript({
			extensionId: manifest.id,
			invitationId: inv.invitationId,
			providerPeerId: self(),
			consumerPeerId: peer,
			scopes: req.scopes,
			did: req.did
		});
		const expected = await pairingProof(fromHex(inv.secretHex), transcript);
		/** A wrong proof or signature counts; enough of them use the invitation up. */
		const failed = async (/** @type {string} */ code, error = '') => {
			inv.failures += 1;
			if (inv.failures >= MAX_FAILED_PAIRINGS) Object.assign(inv, { state: 'used', secretHex: '' });
			await invitations.set(inv.invitationId, inv);
			return denied(code, error);
		};
		if (!constantTimeEqual(expected, req.proof ?? new Uint8Array())) {
			return failed('PAIRING_PROOF_INVALID');
		}
		const hash = await transcriptHash(transcript);
		const refusal = await refusesDid({
			did: req.did,
			proof: req.didProof,
			transcriptHash: hash,
			signIn,
			allowRaw: allowRawStatement,
			required: requireDid
		});
		if (refusal) return failed(refusal, proofNotice(refusal, req));
		if (inv.decision === 'denied') return refuseInvitation(inv, 'PAIRING_DENIED');
		const entry = {
			askedAt: now(),
			peer,
			scopes: [...req.scopes],
			label: String(req.label ?? ''),
			did: String(req.did ?? ''),
			transcript,
			// A provider that does not offer sign-in ignores both fields.
			replaceGrantId: signIn ? String(req.replaceGrantId ?? '') : '',
			replaceProof: req.replaceProof,
			requestHash
		};
		// While the human decides, the named grant is not looked at again: that is for the approval.
		if (inv.state === 'pending' && !inv.decision) {
			if (signIn) waiting.set(inv.invitationId, entry);
			return pending();
		}
		/** The grant this pairing takes the place of. */
		let old = null;
		if (entry.replaceGrantId) {
			old = await replaceable(entry.replaceGrantId, entry.replaceProof, transcript, entry.did);
			// At the first check the invitation stays, with one failed request more; at the approval
			// the refusal uses it up.
			if (!old) {
				return inv.decision ? refuseInvitation(inv, 'REPLACE_REFUSED') : failed('REPLACE_REFUSED');
			}
		}
		// A pairing that names a grant is never granted at once (§5.3).
		if ((confirmInvitations || old) && !inv.decision) {
			// What the approval needs to grant at once; in memory only, as an in-band pairing.
			if (signIn) waiting.set(inv.invitationId, entry);
			const sas = shortAuthString(hash);
			await invitations.set(inv.invitationId, {
				...inv,
				state: 'pending',
				pendingPeer: peer,
				pendingSas: sas,
				pendingRequest: requestHash ? toHex(requestHash) : ''
			});
			emit('pairing:pending', {
				mode: 'invitation',
				id: inv.invitationId,
				peerId: peer,
				label: req.label,
				did: req.did,
				scopes: req.scopes,
				sas,
				...(signIn ? { replaces: old?.grantId ?? '' } : {})
			});
			return pending();
		}
		if (signIn) return (await finishInvitation(inv, entry, old)).response;
		// The secret goes once the invitation is used (§11).
		await invitations.set(inv.invitationId, { ...inv, state: 'used', secretHex: '' });
		return granted(await grant(peer, inv.approvedScopes ?? req.scopes, req.label, req.did));
	}

	/**
	 * Grant a pairing with an invitation at a provider that offers sign-in: the grant with its
	 * secret, the invitation used, and the answer kept for a repeat.
	 *
	 * @param {StoredInvitation} inv
	 * @param {{ peer: string, scopes: string[], label: string, did: string, transcript: Uint8Array, requestHash: Uint8Array | null }} entry
	 * @param {(StoredGrant & { secretHex: string }) | null} old
	 */
	async function finishInvitation(inv, entry, old) {
		const { g, proofBack } = await grantWithSecret({
			scopes: inv.approvedScopes ?? entry.scopes,
			label: entry.label,
			did: entry.did,
			old,
			transcript: entry.transcript
		});
		waiting.delete(inv.invitationId);
		await invitations.set(inv.invitationId, { ...inv, state: 'used', secretHex: '' });
		const response = granted(g, proofBack);
		const { peer, requestHash } = entry;
		const kept = { peer, requestHash, response, grantId: g.grantId };
		keepAnswer(`inv|${inv.invitationId}`, kept, inv.decidedAt);
		return { response, grant: shown(g) };
	}

	/**
	 * The human approved a pairing with an invitation, at a provider that offers sign-in: the grant
	 * is made now, and the three conditions of a replacement are checked once more (§5.3). Runs
	 * under the invitation's lock. Without what the pending pairing asked for (this process started
	 * after it), or when the consumer has not asked for a while, the decision is kept and the next
	 * repeat of the request is granted, when it comes within 2 minutes: no grant is made, and none
	 * replaced, for an app that is gone.
	 *
	 * @param {string} id
	 * @param {Record<string, unknown>} decision
	 */
	async function approveInvitation(id, decision) {
		const inv = await invitations.get(id);
		if (!inv || inv.state === 'used' || inv.decision === 'denied') {
			throw new Error('No pairing waits for approval under this id');
		}
		const approved = /** @type {StoredInvitation} */ ({ ...inv, ...decision, decidedAt: now() });
		if (Math.floor(now() / 1000) > inv.expiresAt) {
			waiting.delete(id);
			throw new UcepError('INVITATION_EXPIRED');
		}
		const entry = waiting.get(id);
		if (inv.state !== 'pending' || !entry || entry.askedAt < now() - PENDING_MS) {
			await invitations.set(id, approved);
			return undefined;
		}
		let old = null;
		if (entry.replaceGrantId) {
			old = await replaceable(
				entry.replaceGrantId,
				entry.replaceProof,
				entry.transcript,
				entry.did
			);
			if (!old) {
				await refuseInvitation(approved, 'REPLACE_REFUSED');
				throw new UcepError('REPLACE_REFUSED', NOT_THERE);
			}
		}
		return (await finishInvitation(approved, entry, old)).grant;
	}

	/**
	 * Step 1 of an in-band pairing (§5.2): the commitment. Its checks and the count run in one go,
	 * with nothing awaited in between.
	 *
	 * @param {any} req the PairRequest @param {string} peer
	 */
	function commitInBand(req, peer) {
		if (!pairingModes.includes('IN_BAND')) return denied('PAIRING_DISABLED');
		if (now() > windowUntil) return denied('PAIRING_DISABLED');
		if (!req.scopes.every((/** @type {string} */ s) => scopes.some((x) => x.name === s))) {
			return denied('SCOPE_NOT_OFFERED');
		}
		for (const [id, p] of inBand) if (p.expiresAt < now() && !p.finishing) inBand.delete(id);
		const live = [...inBand.values()];
		if (live.some((p) => p.peer === peer) || live.length >= 3) return denied('RATE_LIMITED');
		if (startedInWindow >= MAX_IN_BAND_PER_WINDOW) return denied('RATE_LIMITED');
		if (!is32(req.commitment)) return denied('COMMITMENT_MISMATCH');
		startedInWindow += 1;
		const p = {
			pairingId: toBase64url(randomBytes(16)),
			extensionId: manifest.id,
			peer,
			commitment: req.commitment,
			nonceP: randomBytes(32),
			scopes: [...req.scopes],
			label: String(req.label ?? ''),
			expiresAt: now() + PENDING_MS,
			stage: 'committed'
		};
		inBand.set(p.pairingId, p);
		return pending({ pairingId: p.pairingId, nonce: p.nonceP });
	}

	/**
	 * Step 2 of an in-band pairing and its repeats (§5.2): the reveal. One at a time per pairing,
	 * so that of two different ones only the first is shown to the human.
	 *
	 * @param {any} req the PairRequest @param {string} peer
	 */
	async function revealInBand(req, peer) {
		if (!pairingModes.includes('IN_BAND')) return denied('PAIRING_DISABLED');
		const requestHash = await pairRequestHash(req);
		const p = inBand.get(req.pairingId);
		// Approved a moment ago: its grant is being made.
		if (p?.finishing) await p.finishing.catch(() => {});
		if (!p || p.finishing) {
			// Decided: the request of that pairing gets its answer again (§2.1, §5.1).
			const again = signIn ? repeatOf(`inb|${req.pairingId}`, peer, requestHash) : null;
			return again ?? denied('PAIRING_UNKNOWN');
		}
		if (p.expiresAt < now()) {
			inBand.delete(p.pairingId);
			return denied('PAIRING_UNKNOWN');
		}
		// The pairing of another peer or extension: this request changes nothing about it.
		if (p.peer !== peer || p.extensionId !== req.extensionId) return denied('PAIRING_UNKNOWN');
		/** Any other failure ends the pairing. @param {string} code */
		const failed = (code, error = '') => {
			inBand.delete(p.pairingId);
			return denied(code, error);
		};
		if (p.stage === 'committed') {
			const same =
				is32(req.nonce) &&
				constantTimeEqual(
					await inBandCommitment({ nonceC: req.nonce, did: req.did, signIn }),
					p.commitment
				) &&
				JSON.stringify(req.scopes) === JSON.stringify(p.scopes) &&
				String(req.label ?? '') === p.label &&
				(!signIn || req.signIn === true);
			if (!same) return failed('COMMITMENT_MISMATCH');
			const transcript = inBandTranscript({
				extensionId: manifest.id,
				pairingId: p.pairingId,
				providerPeerId: self(),
				consumerPeerId: peer,
				scopes: p.scopes,
				did: req.did,
				nonceC: req.nonce,
				nonceP: p.nonceP
			});
			const hash = await transcriptHash(transcript);
			const refusal = await refusesDid({
				did: req.did,
				proof: req.didProof,
				transcriptHash: hash,
				signIn,
				allowRaw: allowRawStatement,
				required: requireDid
			});
			if (refusal) return failed(refusal, proofNotice(refusal, req));
			if (signIn && req.replaceGrantId) {
				const old = await replaceable(req.replaceGrantId, req.replaceProof, transcript, req.did);
				if (!old) return failed('REPLACE_REFUSED');
				p.replaceGrantId = old.grantId;
				p.replaceProof = req.replaceProof;
			}
			p.transcript = transcript;
			p.requestHash = requestHash;
			p.stage = 'revealed';
			p.did = req.did ?? '';
			p.sas = shortAuthString(hash);
			emit('pairing:pending', {
				mode: 'in-band',
				id: p.pairingId,
				peerId: peer,
				label: p.label,
				did: p.did,
				scopes: p.scopes,
				sas: p.sas,
				...(signIn ? { replaces: p.replaceGrantId ?? '' } : {})
			});
			return pending();
		}
		// What is granted is what the human was shown: anything but a repeat ends the pairing that
		// waits, and changes nothing about one that was decided.
		if (!requestHash || !p.requestHash || !constantTimeEqual(p.requestHash, requestHash)) {
			return p.decision ? denied('PAIRING_UNKNOWN') : failed('COMMITMENT_MISMATCH');
		}
		if (p.decision === 'denied') return failed('PAIRING_DENIED');
		// Where sign-in is offered the grant is made at the approval, not here.
		if (p.decision === 'approved') {
			inBand.delete(p.pairingId);
			windowUntil = 0; // the window closes after the first grant (§5.2)
			return granted(await grant(peer, p.approvedScopes ?? p.scopes, p.label, p.did));
		}
		return pending();
	}

	/**
	 * End an in-band pairing without a grant, at a provider that offers sign-in. The refusal is given
	 * again to the step-2 request for 2 minutes (§5.1), also past the end of the pending pairing.
	 *
	 * @param {any} p the pending pairing
	 * @param {'PAIRING_DENIED' | 'REPLACE_REFUSED'} code
	 */
	function refuseInBand(p, code) {
		inBand.delete(p.pairingId);
		keepAnswer(`inb|${p.pairingId}`, {
			peer: p.peer,
			requestHash: p.requestHash ?? null,
			response: denied(code),
			grantId: ''
		});
	}

	/**
	 * The human approved an in-band pairing, at a provider that offers sign-in: the grant is made
	 * now, the three conditions of a replacement are checked once more, and the answer is kept
	 * for the repeats of the step-2 request, also past the 2 minutes of the pending pairing.
	 *
	 * @param {any} p the pending pairing
	 */
	async function finishInBand(p) {
		const decidedAt = now();
		try {
			let old = null;
			if (p.replaceGrantId) {
				old = await replaceable(p.replaceGrantId, p.replaceProof, p.transcript, p.did);
				if (!old) {
					refuseInBand(p, 'REPLACE_REFUSED');
					throw new UcepError('REPLACE_REFUSED', NOT_THERE);
				}
			}
			windowUntil = 0; // the window closes after the first grant (§5.2)
			const { g, proofBack } = await grantWithSecret({
				scopes: p.approvedScopes ?? p.scopes,
				label: p.label,
				did: p.did,
				old,
				transcript: p.transcript
			});
			const { peer, requestHash } = p;
			const response = granted(g, proofBack);
			const kept = { peer, requestHash, response, grantId: g.grantId };
			keepAnswer(`inb|${p.pairingId}`, kept, decidedAt);
			return shown(g);
		} finally {
			inBand.delete(p.pairingId);
		}
	}

	// ------------------------------------------------------------ signing in (ucep-auth.md §6.3)

	/** @param {string} code @param {Record<string, unknown>} [more] */
	const signInDenied = (code, more = {}) => ({
		signIn: { status: 'DENIED', errorCode: code, ...more }
	});

	/**
	 * Answer a sign-in request within the limit of its connection: every refused one counts, before
	 * proofC and after it, for a minute. The limit is looked at before anything else in the request,
	 * leaves a pending sign-in as it is, and comes whatever grantId was sent: it tells nothing about
	 * a grant. What it refuses itself does not count again, so it always ends.
	 *
	 * @param {any} req the SignInRequest
	 * @param {import('@libp2p/interface').Connection} connection
	 */
	async function answerSignIn(req, connection) {
		// A provider that does not offer sign-in for the extension answers every request so.
		if (!signIn) return signInDenied('SIGN_IN_FAILED');
		const at = now();
		const refusals = (signInRefusals.get(connection) ?? []).filter(
			(t) => t > at - REFUSED_SIGN_INS_MS
		);
		signInRefusals.set(connection, refusals);
		if (refusals.length >= MAX_REFUSED_SIGN_INS) {
			// Until fewer than that lie within the last minute.
			const last = refusals[refusals.length - MAX_REFUSED_SIGN_INS];
			return signInDenied('RATE_LIMITED', {
				retryAfterMs: BigInt(last + REFUSED_SIGN_INS_MS - at)
			});
		}
		const answer = await takeSignIn(req, connection, at);
		// The list of the connection as it is now: requests at the same time share it.
		if (answer.signIn.status === 'DENIED') signInRefusals.get(connection)?.push(at);
		return answer;
	}

	/**
	 * A sign-in request: the first of a sign-in, or the second. Both PeerIds come from the
	 * connection, never from the message. Until proofC has verified, every failure gets the one
	 * answer, SIGN_IN_FAILED, which does not tell which reason applied.
	 *
	 * @param {any} req the SignInRequest
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {number} at ms
	 */
	async function takeSignIn(req, connection, at) {
		const peer = connection.remotePeer.toString();
		const failed = () => signInDenied('SIGN_IN_FAILED');

		// The first request: the consumer asks, the provider proves the grant.
		if (!req.signInId) {
			const formed =
				req.extensionId === manifest.id && isId(req.grantId) && is32(req.nonce) && is32(req.proof);
			const g = formed ? await heldGrant(req.grantId) : null;
			const proved = await provesAsk({
				grant: g ? { secret: fromHex(g.secretHex), did: g.did } : null,
				ownKey,
				extensionId: manifest.id,
				grantId: String(req.grantId ?? ''),
				providerPeerId: self(),
				consumerPeerId: peer,
				nonceC: req.nonce ?? new Uint8Array(),
				proofA: req.proof
			});
			// A grant that has expired is answered like any other here (step 2).
			if (!g || !proved) return failed();
			// One pending sign-in per connection and extension: a new one takes its place.
			for (const [id, p] of signIns) {
				if (p.connectionId === connection.id || p.expiresAt < at) signIns.delete(id);
			}
			// As many per grant as it may have sessions: when no place is left, the oldest goes.
			const ofGrant = [...signIns.values()].filter((p) => p.grantId === g.grantId);
			while (ofGrant.length >= sessionsPerGrant) {
				signIns.delete(/** @type {{ signInId: string }} */ (ofGrant.shift()).signInId);
			}
			const signInId = toBase64url(randomBytes(16));
			const nonceP = randomBytes(32);
			const { proofP } = await provePending({
				secret: fromHex(g.secretHex),
				extensionId: manifest.id,
				grantId: g.grantId,
				signInId,
				providerPeerId: self(),
				consumerPeerId: peer,
				nonceC: req.nonce,
				nonceP
			});
			// Closed meanwhile: nobody comes back for it.
			if (connection.status !== 'open') return failed();
			signIns.set(signInId, {
				signInId,
				connectionId: connection.id,
				grantId: g.grantId,
				nonceC: req.nonce,
				nonceP,
				expiresAt: at + PENDING_MS
			});
			return { signIn: { status: 'PENDING', signInId, nonce: nonceP, proof: proofP } };
		}

		// The second request: the pending sign-in is used once, whatever the outcome.
		const p = isId(req.signInId) ? signIns.get(req.signInId) : undefined;
		if (p) signIns.delete(p.signInId);
		const mine =
			p &&
			p.connectionId === connection.id &&
			p.expiresAt >= at &&
			req.extensionId === manifest.id &&
			is32(req.proof);
		const g = p && mine ? await heldGrant(p.grantId) : null;
		if (!p || !g) return failed();
		const outcome = await opensSession({
			grant: {
				secret: fromHex(g.secretHex),
				did: g.did,
				expired: Boolean(g.expiresAt && g.expiresAt < at)
			},
			transcript: signInTranscript({
				extensionId: manifest.id,
				grantId: g.grantId,
				signInId: p.signInId,
				providerPeerId: self(),
				consumerPeerId: peer,
				nonceC: p.nonceC,
				nonceP: p.nonceP
			}),
			proofC: req.proof,
			did: req.did,
			statement: req.statement,
			statementProof: req.statementProof ?? {},
			consumerPeerId: peer,
			now: Math.floor(at / 1000),
			allowRaw: allowRawStatement
		});
		// Once proofC has verified the provider says why it refuses.
		if (outcome.code === 'STATEMENT_REFUSED') {
			return signInDenied('STATEMENT_REFUSED', { providerTime: BigInt(Math.floor(at / 1000)) });
		}
		if (outcome.code !== 'GRANTED') return signInDenied(outcome.code);
		// Revoked or replaced while the proofs were checked: it opens nothing.
		if (revoked.has(g.grantId) || connection.status !== 'open') return failed();
		// The limit per grant is the last check, and only a sign-in that is granted counts: who does
		// not open the grant can neither spend it nor learn of it. It slows sign-ins down and never
		// refuses the grant altogether.
		const recent = (signInTimes.get(g.grantId) ?? []).filter((t) => t > at - 60_000);
		if (recent.length >= SIGN_INS_PER_MINUTE) {
			signInTimes.set(g.grantId, recent);
			return signInDenied('RATE_LIMITED', { retryAfterMs: BigInt(recent[0] + 60_000 - at) });
		}
		recent.push(at);
		signInTimes.set(g.grantId, recent);

		// This connection now holds a session. It takes the place of the one it held, also one of
		// another grant, and counts once toward the grant's limit.
		endSession(connection.id, 'superseded');
		sessions.set(connection.id, {
			grantId: g.grantId,
			peerId: peer,
			signedInAt: at,
			lastUsedAt: at,
			endsAt: outcome.expiresAt,
			grantExpiresAt: g.expiresAt,
			connection
		});
		const live = [...sessions.entries()].filter(([, s]) => s.grantId === g.grantId);
		for (const [id, s] of live) if (s.connection.status !== 'open') endSession(id, 'closed');
		// No place left: the session that was unused for the longest time goes.
		const open = live
			.filter(([id]) => sessions.has(id) && id !== connection.id)
			.sort(([, x], [, y]) => x.lastUsedAt - y.lastUsedAt);
		while (open.length + 1 > sessionsPerGrant) {
			endSession(/** @type {[string, unknown]} */ (open.shift())[0], 'limit');
		}
		// The grant is signed in to: the GRANTED of its pairing is repeated no longer (§2.1).
		for (const [key, k] of keptAnswers) if (k.grantId === g.grantId) keptAnswers.delete(key);
		await touch(g.grantId, { lastSignInAt: at });
		emit('session:opened', { grantId: g.grantId, peerId: peer });
		return { signIn: { status: 'GRANTED', scopes: g.scopes } };
	}

	/** @param {any} req the CommandRequest @param {import('@libp2p/interface').Connection} connection */
	async function command(req, connection) {
		const peer = connection.remotePeer.toString();
		/** @param {string} code @param {string} [error] @param {string} [data] JSON */
		const fail = (code, error = '', data = undefined) => ({
			command: {
				requestId: req.requestId,
				success: false,
				errorCode: code,
				error,
				...(data === undefined ? {} : { data }),
				timestamp: BigInt(now())
			}
		});
		if (req.extensionId !== manifest.id) return fail('UNKNOWN_EXTENSION');
		const c = Object.hasOwn(commands, req.command) ? commands[req.command] : null;
		if (!c) return fail('UNKNOWN_COMMAND');
		if (!req.requestId || new TextEncoder().encode(req.requestId).length > LIMITS.requestId) {
			return fail('INVALID_ARGUMENTS', 'requestId');
		}
		/** @type {StoredGrant | null | undefined} */
		let g = null;
		/** Whose request ids these are: the grant's where sign-in is offered, the PeerId's elsewhere. */
		let owner = peer;
		if (c.scope && signIn) {
			// The grant of the session this stream's connection holds, never of the PeerId: a
			// command names no grant, the connection it arrives on does (§6).
			const session = sessionOf(connection);
			if (!session) return fail('PAIRING_REQUIRED');
			g = await heldGrant(session.grantId);
			if (!g) {
				endSession(connection.id, 'revoked');
				return fail('PAIRING_REQUIRED');
			}
			if (g.expiresAt && g.expiresAt < now()) return fail('GRANT_EXPIRED');
			if (!g.scopes.includes(c.scope)) return fail('SCOPE_MISSING');
			session.lastUsedAt = now();
			owner = ownerOf(g.grantId);
		} else if (c.scope) {
			g = await grantOf(peer);
			if (!g) return fail('PAIRING_REQUIRED');
			if (g.expiresAt && g.expiresAt < now()) return fail('GRANT_EXPIRED');
			if (!g.scopes.includes(c.scope)) return fail('SCOPE_MISSING');
		}
		if (!c.idempotent) return run(req, c, g, connection, fail);
		const key = `${owner}|${req.requestId}`;
		const earlier = done.get(owner)?.get(req.requestId);
		if (earlier && earlier.at > now() - IDEMPOTENT_MS) return earlier.response;
		// The same request while the first still runs: its answer, not a second run.
		const inFlight = running.get(key);
		if (inFlight) return inFlight;
		const answer = run(req, c, g, connection, fail);
		running.set(key, answer);
		try {
			const response = await answer;
			if (response.command.success) keep(owner, req.requestId, response);
			return response;
		} finally {
			running.delete(key);
		}
	}

	/**
	 * @param {string} owner the grant or the PeerId the request id is unique for
	 * @param {string} requestId @param {any} response
	 */
	function keep(owner, requestId, response) {
		// A grant revoked while its command ran keeps nothing.
		if (ended.has(owner)) return;
		const at = now();
		for (const [p, results] of done) {
			for (const [id, v] of results) if (v.at < at - IDEMPOTENT_MS) results.delete(id);
			if (!results.size) done.delete(p);
		}
		let mine = done.get(owner);
		if (!mine) done.set(owner, (mine = new Map()));
		mine.delete(requestId);
		mine.set(requestId, { at, response });
		while (mine.size > MAX_DONE_PER_PEER)
			mine.delete(/** @type {string} */ (mine.keys().next().value));
	}

	/**
	 * @param {any} req @param {Command} c @param {StoredGrant | null | undefined} g
	 * @param {import('@libp2p/interface').Connection} connection
	 * @param {(code: string, error?: string, data?: string) => any} fail
	 */
	async function run(req, c, g, connection, fail) {
		const peer = connection.remotePeer.toString();

		/** @type {Record<string, unknown> | null} */
		let argsJson = null;
		if (req.argsJson != null) {
			if (req.args.length) return fail('INVALID_ARGUMENTS', 'args and argsJson');
			try {
				argsJson = JSON.parse(req.argsJson);
			} catch {
				return fail('INVALID_ARGUMENTS', 'argsJson is no JSON');
			}
			if (!argsJson || typeof argsJson !== 'object' || Array.isArray(argsJson)) {
				return fail('INVALID_ARGUMENTS', 'argsJson is no object');
			}
		}
		if (c.validate && !c.validate(argsJson, req.args)) return fail('INVALID_ARGUMENTS');

		const limited = isLimited(connection);
		const max = limited ? LIMITS.limitedResponse : limits.response;
		let data;
		try {
			data = await c.handler({
				args: req.args,
				argsJson,
				peerId: peer,
				grant: g ? shown(g) : null,
				requestId: req.requestId,
				limited
			});
		} catch (error) {
			if (error instanceof UcepError) return fail(error.code, error.message, errorData(error, max));
			return fail('INTERNAL');
		}
		const text = data === undefined ? undefined : JSON.stringify(data);
		if (text !== undefined && new TextEncoder().encode(text).length > max - 256) {
			return fail('TOO_LARGE', limited ? 'open a direct connection first' : '');
		}
		if (g) await touch(g.grantId);
		return {
			command: { requestId: req.requestId, success: true, data: text, timestamp: BigInt(now()) }
		};
	}

	/**
	 * What a handler's UcepError says besides its code, as JSON: dropped, not failed, when it
	 * cannot be written as JSON or would not fit the answer, so the consumer still gets the code.
	 *
	 * @param {UcepError} error @param {number} max the most bytes the answer may take
	 */
	function errorData(error, max) {
		if (error.data === undefined) return undefined;
		let text;
		try {
			text = JSON.stringify(error.data);
		} catch {
			return undefined;
		}
		if (text === undefined) return undefined;
		const size = new TextEncoder().encode(text + error.message).length;
		return size > max - 256 ? undefined : text;
	}

	/**
	 * Note when a grant was last used, or last signed in to — unless it was revoked meanwhile
	 * (while the command ran, or while this very write ran): a revoked grant stays so.
	 *
	 * @param {string} grantId
	 * @param {{ lastSignInAt?: number }} [more]
	 */
	async function touch(grantId, more = {}) {
		if (revoked.has(grantId)) return;
		if (signIn) {
			const used = /** @type {any} */ (await grants.get(usageKey(grantId)));
			const next = { lastSignInAt: 0, ...used, usageOf: grantId, lastUsedAt: now(), ...more };
			await grants.set(usageKey(grantId), /** @type {any} */ (next));
			if (revoked.has(grantId)) await grants.delete(usageKey(grantId));
			return;
		}
		const current = await grants.get(grantId);
		if (!current || revoked.has(grantId)) return;
		await grants.set(grantId, { ...current, lastUsedAt: now(), ...more });
		if (revoked.has(grantId)) await grants.delete(grantId);
	}

	/** @param {any} req @param {import('@libp2p/interface').Connection} connection */
	async function respond(req, connection) {
		const peer = connection.remotePeer.toString();
		if (req.manifest)
			return { manifest: { manifest: manifestMessage(), timestamp: BigInt(now()) } };
		if (req.command) return command(req.command, connection);
		if (req.signIn) return answerSignIn(req.signIn, connection);
		if (req.pair) {
			const foreign = req.pair.extensionId !== manifest.id;
			if (!req.pair.invitationId && req.pair.pairingId) {
				if (foreign) return denied('PAIRING_UNKNOWN');
				return serialized(`in-band|${req.pair.pairingId}`, () => revealInBand(req.pair, peer));
			}
			// Before anything else is looked at, so that an invitation is neither used nor counted
			// as failed, and also while a pairing window is open: a consumer that cannot sign in
			// learns at once that it cannot pair here (ucep.md §10.1).
			if (signIn && !req.pair.signIn) return denied('PAIRING_DISABLED', UPDATE_NOTICE);
			if (req.pair.invitationId) {
				if (!pairingModes.includes('INVITATION')) return denied('PAIRING_DISABLED');
				if (foreign) return denied('INVITATION_UNKNOWN');
				const id = String(req.pair.invitationId);
				return serialized(`invitation|${id}`, () =>
					naming(req.pair.replaceGrantId, () => pairWithInvitation(req.pair, peer))
				);
			}
			if (foreign) return denied('UNKNOWN_EXTENSION');
			return commitInBand(req.pair, peer);
		}
		if (req.unpair) {
			// One answer for a grantId it does not hold and for a grant this connection may not
			// unpair: a grantId alone removes nothing and tells nothing (§8).
			const refused = { unpair: { success: false, errorCode: 'INVALID_ARGUMENTS' } };
			if (signIn) {
				// Only on a connection that holds a session of the grant it names.
				const session = sessionOf(connection);
				if (!session || session.grantId !== req.unpair.grantId) return refused;
				return naming(session.grantId, async () => {
					const held = await heldGrant(session.grantId);
					// The session of a grant that has expired ended with it (§6.4).
					if (!held || (held.expiresAt && held.expiresAt < now())) return refused;
					await forget(held);
					emit('grant:revoked', shown(held));
					return { unpair: { success: true } };
				});
			}
			const g = await grants.get(req.unpair.grantId);
			// A grant with a secret belongs to no PeerId, and no PeerId unpairs it.
			if (!g || g.secretHex || g.extensionId !== manifest.id || g.consumerPeerId !== peer) {
				return refused;
			}
			await forget(g);
			emit('grant:revoked', g);
			return { unpair: { success: true } };
		}
		return null;
	}

	/**
	 * @param {import('@libp2p/interface').Stream} stream
	 * @param {import('@libp2p/interface').Connection} connection
	 */
	async function handle(stream, connection) {
		// A longer length prefix is refused before anything is buffered (§11);
		// on a limited connection the stated limits do not hold (§11.1).
		const maxDataLength = isLimited(connection) ? LIMITS.request : limits.request;
		const pb = pbStream(stream, { maxDataLength });
		let req;
		try {
			req = await pb.read(ext.Request, { signal: AbortSignal.timeout(TIMEOUTS.read) });
		} catch {
			stream.abort(new Error('unreadable request'));
			return;
		}
		try {
			const res = await respond(req, connection);
			if (!res) {
				stream.abort(new Error('empty request'));
				return;
			}
			await pb.write(res, ext.Response, { signal: AbortSignal.timeout(TIMEOUTS.answer) });
			await stream.close();
		} catch (error) {
			stream.abort(error instanceof Error ? error : new Error(String(error)));
		}
	}

	return {
		protocol,
		events,
		/** The limits this extension states and enforces off limited connections. */
		limits: Object.freeze({ ...limits }),

		async start() {
			// An invitation holds under the rule it was made under. When this provider begins to offer
			// sign-in, or stops, the open ones and the pairings that wait with one end (§6.1).
			for (const inv of /** @type {any[]} */ (await invitations.values())) {
				if (!inv.invitationId || inv.state === 'used' || !ofThisExtension(inv)) continue;
				if (Boolean(inv.signIn) === signIn) continue;
				await invitations.set(inv.invitationId, { ...inv, state: 'used', secretHex: '' });
			}
			if (signIn) {
				for (const g of await grants.values()) {
					// A grant made before sign-in was offered has no secret and opens nothing here.
					// It goes, so that it does not come back if this provider stops offering
					// sign-in (ucep-auth.md §6.1). Its consumer pairs once more.
					if (g.extensionId !== manifest.id || hasSecret(g)) continue;
					await forget(g);
					emit('grant:revoked', shown(g));
				}
				await sweepExpired();
			}
			libp2p.addEventListener('connection:close', onConnectionClose);
			await libp2p.handle(protocol, handle, { runOnLimitedConnection: true, maxInboundStreams: 8 });
		},

		async stop() {
			await libp2p.unhandle(protocol);
			libp2p.removeEventListener('connection:close', onConnectionClose);
			// Sessions live in memory and with their provider: nothing of them is left (§6.4).
			for (const id of [...sessions.keys()]) endSession(id, 'stopped');
			signIns.clear();
			signInTimes.clear();
			keptAnswers.clear();
			waiting.clear();
			// Nor of an in-band pairing, which lives in memory too, or of the window it began in.
			inBand.clear();
			windowUntil = 0;
		},

		/**
		 * An invitation to show as a QR code or to copy (ucep-auth.md §3).
		 *
		 * @param {{ scopes: string[], ttlSeconds?: number, addrs?: string[] }} options
		 */
		async createInvitation({ scopes: offered, ttlSeconds = 600, addrs }) {
			if (!pairingModes.includes('INVITATION')) throw new Error('Invitations are not offered');
			if (!offered.length || !offered.every((s) => scopes.some((x) => x.name === s))) {
				throw new Error('Offer only scopes the manifest lists');
			}
			const secret = randomBytes(32);
			const invitationId = toBase64url(randomBytes(16));
			const expiresAt = Math.floor(now() / 1000) + ttlSeconds;
			await invitations.set(invitationId, {
				invitationId,
				forExtension: manifest.id,
				signIn,
				secretHex: toHex(secret),
				expiresAt,
				scopes: offered,
				failures: 0,
				state: 'open'
			});
			const listen =
				addrs ??
				libp2p
					.getMultiaddrs()
					.map((a) => a.toString())
					.filter((a) => a.endsWith(`/p2p/${self()}`));
			const invitation = {
				providerPeerId: self(),
				extensionId: manifest.id,
				invitationId,
				secret,
				expiresAt,
				scopes: offered,
				addrs: listen
			};
			return { invitationId, expiresAt, uri: encodeInvitation(invitation) };
		},

		/** @param {string} invitationId */
		async cancelInvitation(invitationId) {
			await serialized(`invitation|${invitationId}`, async () => {
				waiting.delete(invitationId);
				await invitations.delete(invitationId);
			});
		},

		/**
		 * Accept in-band requests for a while (§5.2). For the human's own action, each time: a window
		 * lets at most 10 pairings be started, and every call opens a new one.
		 *
		 * @param {number} [ms]
		 */
		openPairingWindow(ms = PENDING_MS) {
			windowUntil = now() + ms;
			startedInWindow = 0;
		},

		closePairingWindow() {
			windowUntil = 0;
		},

		/**
		 * Approve a pending pairing. `code` is what the human typed: it must be
		 * the SAS the consumer shows (§5.2). Without it nothing is approved, so
		 * an app cannot skip the comparison by mistake.
		 *
		 * Where sign-in is offered the grant is made here, and returned: the app can show what was
		 * granted at once. A pairing that names a grant is checked once more; when that grant is no
		 * longer there to replace, this throws a `UcepError` with the code `REPLACE_REFUSED`, nothing
		 * is granted and the consumer is told the same. Elsewhere, and for a pairing this process
		 * did not see begin, the grant is made when the consumer asks next, and nothing is returned.
		 *
		 * @param {string} id pairingId or invitationId
		 * @param {{ code: string, scopes?: string[] }} options
		 * @returns {Promise<Grant | undefined>}
		 */
		async approve(id, { code, scopes: fewer } = /** @type {any} */ ({})) {
			const p = inBand.get(id);
			const inv = p ? null : await invitations.get(id);
			const sas = p ? p.sas : inv?.pendingSas;
			const offered = p ? p.scopes : (inv?.scopes ?? []);
			if (!sas) throw new Error('No pairing waits for approval under this id');
			if (typeof code !== 'string' || !code)
				throw new Error('Approve with the code the other app shows');
			if (!constantTimeEqual(new TextEncoder().encode(code), new TextEncoder().encode(sas)))
				throw new UcepError('PAIRING_DENIED', 'The codes differ');
			if (fewer && !fewer.every((s) => offered.includes(s)))
				throw new Error('More scopes than asked');
			// No undefined field: a store may encode what it keeps (dag-cbor has no undefined).
			const decision = { decision: 'approved', ...(fewer ? { approvedScopes: fewer } : {}) };
			if (!signIn) {
				if (p) Object.assign(p, decision);
				else if (inv) await invitations.set(id, { ...inv, ...decision });
				return undefined;
			}
			if (p) {
				if (p.finishing) return p.finishing;
				if (p.decision === 'denied' || p.expiresAt < now()) {
					inBand.delete(id);
					throw new Error('No pairing waits for approval under this id');
				}
				Object.assign(p, decision);
				p.finishing = naming(p.replaceGrantId, () => finishInBand(p));
				return p.finishing;
			}
			return serialized(`invitation|${id}`, () =>
				naming(waiting.get(id)?.replaceGrantId, () => approveInvitation(id, decision))
			);
		},

		/**
		 * Decline a pending pairing. Its consumer is told so when it asks next, and where sign-in is
		 * offered every time it asks within 2 minutes.
		 *
		 * @param {string} id pairingId or invitationId
		 */
		async deny(id) {
			const p = inBand.get(id);
			if (p) {
				if (p.finishing) return;
				if (signIn) refuseInBand(p, 'PAIRING_DENIED');
				else p.decision = 'denied';
				return;
			}
			await serialized(`invitation|${id}`, async () => {
				const inv = await invitations.get(id);
				if (!inv || inv.state === 'used') return;
				if (signIn) await refuseInvitation(inv, 'PAIRING_DENIED');
				else await invitations.set(id, { ...inv, decision: 'denied' });
			});
		},

		/**
		 * The grants of this extension, without their secrets.
		 *
		 * @returns {Promise<Grant[]>}
		 */
		async grants() {
			const all = await grants.values();
			const used = new Map(all.map((/** @type {any} */ u) => [u.usageOf, u]));
			return all
				.filter((g) => g.extensionId === manifest.id)
				.map((g) => {
					const u = hasSecret(g) ? used.get(g.grantId) : undefined;
					return u
						? { ...shown(g), lastUsedAt: u.lastUsedAt, lastSignInAt: u.lastSignInAt }
						: shown(g);
				});
		},

		/**
		 * The sessions that are open: one per connection that signed in (ucep-auth.md §6.4). They
		 * live in memory, and a new start has none.
		 *
		 * @returns {Session[]}
		 */
		sessions() {
			const at = now();
			return [...sessions.values()]
				.filter(
					(s) =>
						s.endsAt >= Math.floor(at / 1000) &&
						!(s.grantExpiresAt && s.grantExpiresAt < at) &&
						s.connection.status === 'open'
				)
				.map(({ connection: _connection, grantExpiresAt: _expires, ...s }) => s);
		},

		/**
		 * Revoke a grant: it opens nothing from now on, and its sessions end at once.
		 *
		 * @param {string} grantId
		 */
		async revoke(grantId) {
			await naming(grantId, async () => {
				const g = await grants.get(grantId);
				if (g) {
					await forget(g);
					emit('grant:revoked', shown(g));
				}
			});
		}
	};
}
