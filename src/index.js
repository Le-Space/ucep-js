// SPDX-License-Identifier: MIT
// UCEP: the Universal Connectivity Extension Protocol, wire revision 3.
// Spec: https://github.com/Le-Space/ucep-spec

export { createProvider } from './provider.js';
export { createConsumer } from './consumer.js';
export {
	UCEP_VERSION,
	LIMITS,
	RELAY_BUDGET,
	TIMEOUTS,
	UcepError,
	compatible,
	isLimited,
	isScope,
	parseProtocolId,
	statedLimits,
	protocolId
} from './protocol.js';
export {
	encodeInvitation,
	encodeProviderLink,
	parseInvitation,
	parseProviderInput,
	wrapInLink
} from './links.js';
export {
	STATEMENT_SECONDS,
	inBandCommitment,
	inBandTranscript,
	invitationTranscript,
	pairingProof,
	parseStatement,
	replaceProof,
	replacedProof,
	shortAuthString,
	signInAsk,
	signInProofA,
	signInProofC,
	signInProofP,
	signInTranscript,
	statementText,
	transcriptHash
} from './transcript.js';
export { canonicalDidKey, checkStatement, parseDidKey, verifyDidProof } from './did.js';
export { memoryStore } from './store.js';
export { ext as messages } from './pb/messages.js';
