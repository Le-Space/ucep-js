// SPDX-License-Identifier: MIT
// The enum codec of the generated messages, in place of protons-runtime's.
//
// From wire revision 3 on a decoder MUST NOT fail on an enum value it does not
// know (ucep.md §10). protons-runtime 8 throws on one and loses the whole
// message, so `scripts/generate.sh` points the generated code here.
//
// Decoding a number the enum does not name gives UNRECOGNIZED, and the rest of
// the message is read as usual. Who reads the field decides what it means: an
// unknown ErrorCode is INTERNAL, an unknown PairingMode a mode that is not
// used, an unknown status a refusal, an unknown DidProof format a proof that
// does not verify. Encoding stays strict: a name the enum does not have throws.

import { enumeration as strict } from 'protons-runtime';

/** What an enum field holds after decoding a value this revision does not know. */
export const UNRECOGNIZED = 'UNRECOGNIZED';

/**
 * @param {Record<string | number, string | number>} values the enum with its reverse mapping
 */
export function enumeration(values) {
	const codec = strict(values);
	return {
		...codec,
		/** @param {{ int32: () => number }} reader */
		decode: (reader) => values[reader.int32()] ?? UNRECOGNIZED
	};
}
