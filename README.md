# @le-space/ucep

Reference implementation of the **Universal Connectivity Extension Protocol (UCEP)**, wire revision 2: one libp2p peer offers an _extension_ – named commands – and others discover it, call it, and pair with it for the commands that need permission.

Spec: [Le-Space/ucep-spec](https://github.com/Le-Space/ucep-spec) (Working Draft). This library follows it and passes its test vectors.

- **Provider**: serves an extension on `/uc/extension/{id}/{version}`, answers the manifest, runs commands, checks grants and scopes, keeps idempotent results, refuses answers too large for a relayed connection.
- **Consumer**: finds extensions through identify (never through pubsub), keeps a catalogue with online / withdrawn / offline status, adds providers by PeerId, multiaddr or provider link, calls commands.
- **Pairing**: with an invitation (QR code or link, `web+ucep:pair?…`, HMAC proof bound to both PeerIds), or in-band over libp2p (commit and reveal, the same six-digit code on both screens, the provider's human approves). Optional DID binding: `did:key` Ed25519 or P-256 (in either spelling of the point), signed directly or by a passkey (WebAuthn); a provider can require it.
- Plain JavaScript (ESM, JSDoc), libp2p 3, WebCrypto only: runs in browsers and in Node 22+.

How it runs between peers, step by step, and the extensions in use today: [docs/sequences.md](docs/sequences.md).

## Provider

```js
import { createProvider } from '@le-space/ucep';

const provider = createProvider({
	libp2p,
	manifest: {
		id: 'invoice',
		name: 'Rechnungen',
		version: '0.1.0',
		scopes: [{ name: 'invoice:eigenbeleg:create', description: 'Eigenbelege erstellen' }]
	},
	commands: {
		help: { handler: () => ({ commands: ['help', 'create-eigenbeleg'] }) },
		'create-eigenbeleg': {
			scope: 'invoice:eigenbeleg:create',
			idempotent: true,
			handler: async ({ argsJson, grant }) => ({ number: 'EB-2026-001' })
		}
	}
});
await provider.start();

// Invitation: show `uri` as a QR code
const { uri } = await provider.createInvitation({ scopes: ['invoice:eigenbeleg:create'] });

// In-band: open a window, show the code, let the human type what the other app shows
provider.openPairingWindow();
provider.events.addEventListener('pairing:pending', ({ detail }) => {
	// detail: { mode, id, peerId, label, did, scopes, sas }
});
// The code is required: without the one the other app shows, nothing is approved.
await provider.approve(id, { code: typedByHuman });
```

**A required DID.** An extension whose document requires a bound DID (ucep-auth.md §9) passes `requireDid: true`: a pairing that binds none is refused with `DID_REQUIRED`, after the proof and before the DID's signature is checked, in both modes.

**Saying more than the code.** A handler throws `new UcepError(code, message, { data })`, for example `new UcepError('INVALID_ARGUMENTS', 'ref: unknown-card', { data: { field: 'ref', reason: 'unknown-card' } })`. The consumer's `call` rejects with a `UcepError` whose `data` is the JSON as sent. Data that cannot be written as JSON, or would not fit the answer, is dropped and the code still arrives. A failed answer is never kept for idempotency, so the same `requestId` runs again.

## Consumer

```js
import { createConsumer } from '@le-space/ucep';

const consumer = createConsumer({ libp2p, label: 'Belege, Laptop' });
await consumer.start();

await consumer.addProvider(pastedPeerIdOrLink); // lists what the provider serves
await consumer.pairWithInvitation(scannedText); // or:
await consumer.pairInBand(peerId, 'invoice', {
	scopes: ['invoice:eigenbeleg:create'],
	onCode: showBig
});

const result = await consumer.call(peerId, 'invoice', 'create-eigenbeleg', { reason: '…' });
```

**Binding a DID.** `createConsumer({ libp2p, label, did, signDid })` binds `did` to every pairing (ucep-auth.md §9); `signDid(transcriptHash)` returns the proof: `RAW`, or `WEBAUTHN` from a passkey assertion with the hash as its challenge.

- A passkey provider may spell its P-256 `did:key` with the uncompressed point (multicodec `0x1200`, then `0x04 ‖ x ‖ y`, 65 bytes). The did:key spec and the provider use the compressed one (33 bytes), so the consumer binds that spelling. It is the same key, and the signature does not change: pass the DID as you have it.
- `canonicalDidKey(did)` gives the same spelling to an app that stores or shows the DID.
- A DID no provider could verify fails the pairing at once with `UcepError` `DID_SIGNATURE_INVALID`, before anything is sent. That covers a DID that is not a `did:key`, another key type, and a point not on P-256.

Through a relay (two browsers), the consumer reuses the connection it has: libp2p would open a new relayed connection for every call, and a provider refuses more than five a second from the relay's address. Once a minute per peer it tries for a direct one (WebRTC) beside the calls. No call waits for that: it goes over the connection that is open, or over a relayed one when none is, and later calls go over the direct one once it is there. Only a request over 64 KiB on a **limited** connection (below) waits for the try, up to 15 seconds.

## Limits per extension

By default a request may be 64 KiB and an answer 1 MiB (ucep.md §11). An extension that needs more states it in its manifest (§11.1):

```js
const provider = createProvider({ libp2p, manifest, commands, limits: { request: 1024 * 1024 } });

const consumer = createConsumer({ libp2p, label: 'Belege, Laptop', limits: { request: 1024 * 1024 } });
await consumer.limitsFor(peerId, 'belege-bridge'); // { request: 1048576, response: 1048576 }
```

- The provider states the limits in the manifest's `limits`, reads requests up to them and refuses a longer length prefix before buffering it. It may not state less than the defaults.
- The consumer sends and reads at most `min(its own, the stated limit)`; the defaults where the provider states none (an older provider) or the consumer sets none. It reads the manifest first when a request needs more than it knows of. A request over the limit fails **locally** with `UcepError` `TOO_LARGE` (its `limit` says the bytes allowed, `part` is `'request'`), before anything is sent; an answer over it fails with `TOO_LARGE` too.
- On a **limited** connection (relayed, with a data limit below `RELAY_BUDGET`) 64 KiB holds both ways, whatever the manifest says: the consumer fails with `TOO_LARGE`, `open a direct connection first`. An answer can fail this way while a direct connection is still coming up; the library does not repeat the command by itself, since its handler has run.
- Security: a bigger limit lets any peer that can open the stream make the provider buffer that much, eight streams at a time. State one only for peers admitted before the protocol, for example behind a gate of known devices, and only as big as the extension needs.

Grants and the catalogue live in memory by default; pass `store` with your own key-value stores to keep them across restarts (the spec asks for it, together with a stable libp2p key).

## Tests

```bash
npm test
```

- the spec's test vectors (invitation URI, transcripts, proofs, codes, DID signatures);
- DID binding with fresh Ed25519 and P-256 keys, including a passkey assertion;
- two and three real libp2p nodes over the in-memory transport (Noise, Yamux, identify): discovery and manifest, scopes and error codes, idempotency, both pairing modes, a DID bound and a DID faked, revocation and unpairing, a provider going offline and an extension withdrawn;
- limits per extension: a provider stating 1 MiB and consumers with and without a limit of their own, an older provider stating none, a request over the limit failing locally, a longer length prefix refused before buffering, a limited relayed connection at 64 KiB and a generous relay carrying the stated limit;
- a P-256 `did:key` in either spelling: the uncompressed one pairs in both modes and is bound and shown in the compressed one, the compressed one still pairs, and a DID no provider could verify is refused before anything is sent;
- error data and a required DID: `data` on a failed command, dropped when too large or no JSON, a failed idempotent command run again, `DID_REQUIRED` in both pairing modes and only after a wrong proof is told;
- hardening: two peers racing for one invitation, a grant revoked while its command runs, a retry while an idempotent command still runs, the bound on kept results, approving without the code, an overlong `did:key`.

## Protobuf

`src/pb/messages.proto` is a copy of the spec's; `npm run generate` rebuilds `src/pb/messages.js` (protons, then esbuild).

## License

MIT
