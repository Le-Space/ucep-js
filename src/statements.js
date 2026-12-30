// SPDX-License-Identifier: MIT
// The consumer's statement (ucep-auth.md §6.2): the DID's key signs once per
// PeerId, for at most 24 hours, and one statement serves every connection and
// every provider while it lasts. With a passkey each one is a prompt, so it is
// asked for once and kept, and never made unless a call of the app needs it.

import { fromBase64url, sha256, toBase64url } from './crypto.js';
import { checkStatement } from './did.js';
import { UcepError } from './protocol.js';
import { memoryStore } from './store.js';
import { STATEMENT_SECONDS, statementText } from './transcript.js';

/**
 * How long before its end a statement is taken for ended, in seconds: a provider's clock may be
 * ahead, and a sign-in takes a moment.
 */
export const STATEMENT_MARGIN_SECONDS = 60;

/**
 * @typedef {object} StoredStatement strings and numbers only, so that any store can keep it. It
 *   belongs to one device (ucep-auth.md §11): never put it into a store that devices share.
 * @property {string} peerId
 * @property {string} did
 * @property {number} expiresAt Unix seconds
 * @property {string} statement the signed text
 * @property {string} format
 * @property {string} signature base64url
 * @property {string} authenticatorData base64url, '' for RAW
 * @property {string} clientDataJSON base64url, '' for RAW
 */

/**
 * @typedef {object} Statement
 * @property {string} did
 * @property {Uint8Array} statement
 * @property {import('./did.js').DidProof} proof
 * @property {number} expiresAt Unix seconds
 */

/**
 * @typedef {object} StatementInfo what is being signed, for a dialog of the app
 * @property {Uint8Array} statement the five lines; the callback signs their SHA-256
 * @property {string} did
 * @property {string} peerId
 * @property {number} issuedAt Unix seconds
 * @property {number} expiresAt Unix seconds
 */

/**
 * Wait for a promise, but no longer than a signal allows. The promise goes on: another caller may
 * wait for it.
 *
 * @template T
 * @param {Promise<T>} promise
 * @param {AbortSignal | undefined} signal
 * @returns {Promise<T>}
 */
export function until(promise, signal) {
	if (!signal) return promise;
	return new Promise((resolve, reject) => {
		const stop = () => reject(signal.reason ?? new Error('aborted'));
		if (signal.aborted) return stop();
		signal.addEventListener('abort', stop, { once: true });
		promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', stop));
	});
}

/**
 * @param {object} init
 * @param {() => string} init.did the DID as pairings bind it, '' for none
 * @param {() => string} init.peerId this node's own
 * @param {((hash: Uint8Array, info: StatementInfo) => Promise<import('./did.js').DidProof>) | undefined} init.sign
 * @param {import('./store.js').KeyValue<StoredStatement>} [init.store]
 * @param {number} [init.seconds] how long a statement lasts, at most 86 400
 * @param {() => number} init.now ms
 */
export function createStatements({
	did,
	peerId,
	sign,
	store = memoryStore(),
	seconds = STATEMENT_SECONDS,
	now
}) {
	if (
		!Number.isSafeInteger(seconds) ||
		seconds <= STATEMENT_MARGIN_SECONDS ||
		seconds > STATEMENT_SECONDS
	) {
		throw new Error(
			`statementSeconds must be more than ${STATEMENT_MARGIN_SECONDS} and at most ${STATEMENT_SECONDS}`
		);
	}
	/** The one prompt that is open. @type {Promise<Statement> | null} */
	let asking = null;

	/** Whether a statement still has the margin left. @param {number} expiresAt */
	const lasts = (expiresAt) => Math.floor(now() / 1000) + STATEMENT_MARGIN_SECONDS < expiresAt;

	/**
	 * The statement that is kept for this PeerId and DID, or null. Nobody is asked. What a store
	 * hands back is checked like one that was just signed, so a broken entry is made anew instead
	 * of being refused by every provider for a day.
	 *
	 * @returns {Promise<Statement | null>}
	 */
	async function kept() {
		const own = did();
		if (!own) return null;
		const s = await store.get(peerId());
		if (!s || s.did !== own || s.peerId !== peerId() || !lasts(s.expiresAt)) return null;
		try {
			const statement = new TextEncoder().encode(s.statement);
			const proof = /** @type {import('./did.js').DidProof} */ ({
				format: s.format,
				signature: fromBase64url(s.signature),
				...(s.format === 'WEBAUTHN'
					? {
							authenticatorData: fromBase64url(s.authenticatorData),
							clientDataJSON: fromBase64url(s.clientDataJSON)
						}
					: {})
			});
			const checked = await check(statement, proof);
			if (!checked.ok || checked.did !== own || checked.expiresAt !== s.expiresAt) return null;
			return { did: own, statement, proof, expiresAt: checked.expiresAt };
		} catch {
			return null;
		}
	}

	/**
	 * What a provider would check. Whether it takes a RAW proof depends on the extension's
	 * document, which only the provider's side knows here.
	 *
	 * @param {Uint8Array} statement
	 * @param {import('./did.js').DidProof} proof
	 */
	const check = (statement, proof) =>
		checkStatement({
			statement,
			proof,
			peerId: peerId(),
			now: Math.floor(now() / 1000),
			allowRaw: true
		});

	/** @returns {Promise<Statement>} */
	async function make() {
		const own = did();
		if (!own || !sign) {
			throw new UcepError(
				'SIGN_IN_FAILED',
				'signing in needs the options `did` and `signStatement`',
				{ signIn: { proved: true } }
			);
		}
		// By this device's own clock, and by no other: a statement for a later time would lie
		// ready for whoever copies it (§6.2).
		const issuedAt = Math.floor(now() / 1000);
		const expiresAt = issuedAt + seconds;
		const statement = statementText({ did: own, peerId: peerId(), issuedAt, expiresAt });
		const proof = await sign(await sha256(statement), {
			statement,
			did: own,
			peerId: peerId(),
			issuedAt,
			expiresAt
		});
		const checked = await check(statement, proof ?? {});
		if (!checked.ok) {
			throw new UcepError(
				'STATEMENT_REFUSED',
				checked.rule === 'user-verification'
					? 'the passkey did not verify its user: ask for the assertion with userVerification "required"'
					: `no provider would take this statement (${checked.rule})`,
				{ signIn: { proved: true, rule: checked.rule } }
			);
		}
		const made = { did: own, statement, proof, expiresAt };
		await store.set(peerId(), {
			peerId: peerId(),
			did: own,
			expiresAt,
			statement: new TextDecoder().decode(statement),
			format: String(proof.format),
			signature: toBase64url(proof.signature ?? new Uint8Array()),
			authenticatorData: toBase64url(proof.authenticatorData ?? new Uint8Array()),
			clientDataJSON: toBase64url(proof.clientDataJSON ?? new Uint8Array())
		});
		// A statement of an earlier PeerId that has ended is of no use to anybody.
		const at = Math.floor(now() / 1000);
		for (const s of await store.values()) if (s.expiresAt < at) await store.delete(s.peerId);
		return made;
	}

	return {
		kept,

		/**
		 * The statement of this PeerId: the kept one, or a new one, for which the app's callback is
		 * asked. Calls that need one at the same time share one prompt.
		 *
		 * @param {{ signal?: AbortSignal }} [options] how long this caller waits; the prompt stays
		 *   open for the others
		 * @returns {Promise<Statement>}
		 */
		async get({ signal } = {}) {
			if (!asking) {
				const s = await kept();
				if (s) return s;
			}
			asking ??= make().finally(() => {
				asking = null;
			});
			// Whoever stopped waiting leaves nobody to hear of a refusal.
			asking.catch(() => {});
			return until(asking, signal);
		},

		/** Drop the statement of this PeerId, so that the next call that needs one makes a new one. */
		async forget() {
			await store.delete(peerId());
		}
	};
}
