# @le-space/ucep

Reference implementation of the **Universal Connectivity Extension Protocol (UCEP)**, wire revision 3: one libp2p peer offers an _extension_ – named commands – and others discover it, call it, and pair with it for the commands that need permission.

Spec: [Le-Space/ucep-spec](https://github.com/Le-Space/ucep-spec) (Working Draft). This library follows it and passes its test vectors. Revision 3, signing in to a grant, is a draft there.

- **Provider**: serves an extension on `/uc/extension/{id}/{version}`, answers the manifest, runs commands, checks grants and scopes, keeps idempotent results, refuses answers too large for a relayed connection.
- **Consumer**: finds extensions through identify (never through pubsub), keeps a catalogue with online / withdrawn / offline status, adds providers by PeerId, multiaddr or provider link, calls commands.
- **Pairing**: with an invitation (QR code or link, `web+ucep:pair?…`, HMAC proof bound to both PeerIds), or in-band over libp2p (commit and reveal, the same six-digit code on both screens, the provider's human approves). Optional DID binding: `did:key` Ed25519 or P-256 (in either spelling of the point), signed directly or by a passkey (WebAuthn); a provider can require it.
- **Signing in** (`signIn: true`, off by default): a grant is opened by the DID it bound and a secret of its own, together, with a sign-in on every connection. It works from any PeerId and any of the user's devices, and the consumer knows its provider by the same secret at whatever PeerId. See [below](#signing-in-to-a-grant).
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

**What is granted is what the human was shown.** While a pairing waits, only a repeat of its request is answered: the same PeerId, and every field equal but `timestamp`. Another request with the invitation gets `INVITATION_USED` and changes nothing. In-band it ends the pairing, with `COMMITMENT_MISMATCH`.

**A window allows ten.** At most 10 in-band pairings are started per `openPairingWindow()`, whatever becomes of them. After that a consumer gets `RATE_LIMITED` until the window is opened anew. So open it for an action of the human only, never on a timer or after a pairing that failed. When one more is refused in a window that is used up, the event `pairing:window-used-up` comes, once per window: tell the human that more pairings were started than their own apps are likely to need, that an app of theirs may be among those refused, and let them decide about a new window.

**Three wait at once.** While 3 in-band pairings wait, a further app gets `RATE_LIMITED` as well, perhaps the one your user has just started. The event `pairing:waiting-full` says so, once per window, with `{ waiting: 3, shown }`: `shown` of them came with `pairing:pending`, so your user can decline those they do not know with `deny(id)` and start their app again. The others have only begun and are not on the screen: say that they end by themselves within 2 minutes. When the window is used up too, only `pairing:window-used-up` comes. Each provider tells this of its own extension. An app that offers several says in both notices which one it is, so that its user declines the right requests and opens the right window.

**The first approval ends the rest.** With `approve()` of an in-band pairing the window closes, and every other in-band pairing that waits ends: its consumer gets `PAIRING_UNKNOWN`, and nobody can approve it any more by mistake. For each one that was shown, the event `pairing:ended` comes, with its `id`, `label`, `did` and the `reason` `another-approved`: take it off the screen, and say that an app of the human's own has to be started again, in a new window. So two apps are paired one after the other. When your app offers several extensions on one node, each has its own `openPairingWindow()` and its own count, and one approval closes them all. Let your user open the window of one extension at a time: with several opened by one tap, each would count for itself, which is more than the specification allows for one window. Pairings with an invitation are not touched, and an approval that is taken back brings nothing back.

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

## Signing in to a grant

Without it, a grant belongs to the consumer's PeerId and is lost with it. A provider that **offers sign-in** has another kind of grant (ucep-auth.md §2.1, §6): it has a secret, handed over once with `GRANTED`, and it binds a DID. Both together open it, on each connection anew, and no PeerId has to stay the same.

### The provider

```js
const provider = createProvider({ libp2p, manifest, commands, signIn: true, store });
```

- Commands with a scope run only on a connection that signed in, under the grant of that sign-in. Public commands and the manifest are answered for every peer, as before.
- Every pairing binds a DID that can sign in. A pairing without one gets `DID_REQUIRED`. So does one whose DID proof comes from a passkey that did not verify its user (no UV flag), or is `RAW`. Pass `allowRawStatement: true` only where the extension's document says that a statement may be `RAW` (ucep-auth.md §6.2).
- A consumer that cannot sign in gets `PAIRING_DISABLED`, with a sentence to show.
- **Turning it on ends the grants there are.** They have no secret, so `start()` revokes them (`grant:revoked`), and each consumer pairs once more. There is no way back: without `signIn` a grant with a secret opens nothing.
- **Open invitations end as well**, when sign-in is turned on and when it is turned off: make new ones after `start()`. A restart that changes nothing about it leaves them as they are.
- **A grant is made when the other app fetches it, not at the approval.** After `approve(id, { code })` that app has two minutes to ask again, and as a rule it does so within a second: the event `pairing:granted` says that the grant is there. If it does not come, nothing was granted. A grant that the new one replaces serves as before until then, so an app that was asleep loses nothing. The dialog should say "approved, waiting for the other app" until the event, and not "connected".
- **Show the approvals that wait, and let your user take one back.** Until the grant is made it is in no list of grants and cannot be revoked. `approvals()` lists those pairings, each with its `label`, `did`, `scopes`, the grant it `replaces` and the time `until` which it waits. `deny(id)` takes the approval back: the other app is told that it was declined, and a grant it was to replace stays. It returns `false` when it came too late; if the grant was made, `revoke(grantId)` ends it, but that does not bring back the grant it replaced: say so where your user revokes one, since the other app then has to pair anew. When nothing comes of an approval, the event `pairing:not-granted` says so, with the `reason` `not-fetched` or `replace-refused`: tell your user, who may count on the new connection or on the end of the old one, and look in `grants()` whether the grant in `replaces` still stands. Read `approvals()` anew at both events, and listen before `start()`, which reports an approval that ended while your app was closed. An in-band pairing does not outlive your app: its approval ends with it, and is reported after the next start.
- `approve()` throws `REPLACE_REFUSED` when the grant that the pairing names is not there any more, and `INVITATION_EXPIRED` after the invitation's end.
- An answer that was lost on the way is given again to its own request for two minutes: `GRANTED` from the grant on, `PAIRING_DENIED` and `REPLACE_REFUSED` from the decision on. For `GRANTED` this holds after a restart too. What that takes is noted in `store.invitations`, without the secret, and goes after its time: keep that store on this device, also where the user's devices share `store.grants`.
- `pairing:pending` carries `replaces`: the `grantId` whose place the new grant takes, or `''`. The dialog says which grant that is, and that the app can come back from its user's other devices without a new pairing.
- `sessions()` lists the connections that are signed in, `grants()` shows `lastSignInAt`, and there are the events `session:opened`, `session:closed` and `grant:replaced`. `revoke(grantId)` ends a grant's sessions at once.
- One grant has at most 8 sessions (`sessionsPerGrant`); the one unused for the longest time goes, and its consumer signs in again when it needs it.

### The consumer

```js
const consumer = createConsumer({
	libp2p,
	label: 'Belege, Laptop',
	did,
	// Both are an assertion with the hash as its challenge, and the authenticator MUST verify its user.
	// The binding of a pairing:
	signDid: (hash) => assertion(hash, { userVerification: 'required' }),
	// The statement of the day:
	signStatement: (hash, { peerId, expiresAt }) => assertion(hash, { userVerification: 'required' }),
	store: { grants, catalogue, statements }
});

await consumer.pairWithInvitation(scannedText);
await consumer.call(peerId, 'invoice', 'create-eigenbeleg', { reason: '…' }); // signs in by itself
```

- `call` and `unpair` sign in on the connection they use, also when that is another one than last time, and send the same request again when the provider had ended the session.
- **Ending a pairing that has expired.** Nobody can sign in to a grant that has expired, so `unpair` rejects with `GRANT_EXPIRED` and ends nothing at the provider. Drop it with `forgetGrant(grantId)`, and say that the other app may still list it until it is removed there; a provider with this library removes it after 30 days. Say that it has expired only when `error.signIn.ownRecordExpired` is true, and otherwise that the other app said so: anyone who holds the secret can give that answer. When the sign-in fails for another reason, the provider being offline for one, it is the same, and the app names that reason.
- **One prompt per PeerId and day.** A statement says that this DID uses this PeerId until a time, at most 24 hours. It names no provider, so one serves them all. `signStatement` is asked only within a call the app made, and calls at the same time share the answer. Around a first pairing a passkey is asked twice: for the statement and for the binding.
- `prepareSignIn()` makes the statement at a moment the app chooses, for example on a click, as some browsers want one before a passkey prompt. `signInReady()` tells whether there is one, without asking. `forgetStatement()` drops it.
- **Nothing is sent to a peer that does not prove the grant**: no command, also not a public one and whatever its manifest says, no DID and no statement. Then `call` fails with `SIGN_IN_FAILED` and `error.signIn.proved === false`. The grant may have been revoked, or another peer may answer there; the consumer cannot tell which. Say so to the user, and start no pairing by yourself.
- **The provider moved.** `addGrantAddress(grantId, link)` tries this one grant at a new address and keeps it beside the old ones, without a new pairing. `call` tries all of them, so an app that still passes the old PeerId reaches the new one. The event `grant:address` says when a grant was proved at a PeerId for the first time; tell the user. An address where the grant could not be proved for 30 days is dropped, unless it is the only one, and `removeGrantAddress` drops one at once. The grant remembers such a PeerId: a call to it goes to the addresses that are left, never to whoever answers there.
- **A pairing is asked for until it is answered**, also when a connection breaks or the app was asleep: the grant waits for two minutes after the human's approval, and the consumer cannot know when that was. `timeoutMs` does not hold here. When nobody answers, it gives up 6 minutes after the start in-band, and 4 minutes after the invitation's end. Pass `signal` to both pairings and give the user a button for it: what is approved after that is not fetched, and nothing is granted. A request that is on its way when the user ends it has 3 seconds more. If it brings the grant, the pairing succeeds all the same, since the provider has made the grant already and ended the one it replaces: show the user that the app is connected.
- **Pairing again** takes the place of the grant this consumer holds for that provider, when there is exactly one. The provider's human confirms it. The result has `replaced`, or `keptBeside` when the provider granted without proving the old grant back: then both stand, and the user should hear that this is another pairing. Choose with `replace: grantId`, or name none with `replace: false`.
- **When the old grant cannot be replaced**, the pairing fails with `REPLACE_REFUSED`, also when the app named none itself: the provider does not hold that grant any more. The library starts no other pairing by itself. Offer the user to pair without it (`replace: false`), and say that the old pairing is not taken over. An invitation refused at once can be used again; one refused when the human approved, or after that, is used up. Until the new grant is fetched the old one serves as before. A grant chosen by its id is also refused at a provider that does not offer sign-in.
- **When a secret may have been copied**, pair again with a new invitation and `pairWithInvitation(text, { replace: grantId, copied: true })`. The new grant keeps the invitation's PeerId alone. Nothing is sent to the old grant's other addresses any more, as one of them may be the copier's; `addGrantAddress` adds the provider's other devices again.
- **A sign-in waits when the provider asks it to**, up to 60 seconds at a time, and starts again a few times. For the first answer of a peer, which has proved nothing yet, it waits 10 seconds. Pass `signal` to a call that must not take that long.
- **Two grants at one provider** share a connection, and a connection has one session. Pass `grantId` to say which one a call is for. The library signs in anew at each change, and the provider limits how often, so do not alternate between them call by call.
- `forgetGrant(grantId)` drops a grant on this side only.

What went wrong around a sign-in is in `error.signIn`:

| `error.code` | What the app does |
|---|---|
| `SIGN_IN_FAILED`, `proved: false` | "The app at this address did not prove the pairing." Offer a new link, or to remove the integration. |
| `SIGN_IN_FAILED`, `RATE_LIMITED`, `proved: true` | The library has waited and tried a few times. Try again later (`retryAfterMs`, at most 60 000). |
| `STATEMENT_REFUSED` | Show `providerTime` beside `ownTime` when they differ. Never sign for the provider's time. |
| `DID_MISMATCH` | This grant belongs to another DID than the one the app signs with now. |
| `GRANT_EXPIRED` | Pair again only when `ownRecordExpired` is true. Otherwise tell the user what the provider said. |

### What an app keeps, and how

| `store` | Holds | How |
|---|---|---|
| provider `grants` | the grants, with `secretHex` | Durable and encrypted. The secret has to be readable for the provider, so it is as safe as this store. The devices of one user may share it. The use of a grant is noted in a record of its own (`used|<grantId>`), so noting it cannot bring back a grant that another device revoked. |
| provider `invitations` | open invitations, with their secrets until they are used | Durable is optional. |
| consumer `grants` | the grants, with `secretHex` and the addresses they were proved at | Durable and encrypted. The devices of one user may share it, when only they can read it. Then each of them signs in without a new pairing. A grant has two records: `sign-in|<grantId>`, written once, and `sign-in-at|<grantId>` with its addresses. |
| consumer `statements` | the statement of the day | **This device only, never shared.** Without it the statement lives in memory and a reload asks for a new one. It is of use after a reload only when the libp2p key is kept as well. |
| consumer `catalogue` | what providers serve | Public. |

- `grants()`, events and a handler's `grant` never contain a secret. Read the stores only to copy them, and log neither a stored grant nor a statement.
- The records are plain objects of strings, numbers, booleans and arrays. Keep them whole, with the fields you do not know.
- The libp2p key may be new on every start for grants to sign in to. For a grant of the old kind it must be kept, as before.
- Sessions live in memory, and a new start has none. So do the answers of idempotent commands and in-band pairings, as before.

### What changes for an app that upgrades

**A consumer app** that does nothing keeps working at every provider that does not offer sign-in, with its grants and its stores as they are. To be ready for one that does:

1. Pass `signStatement` beside `did` and `signDid`. `consumer.canSignIn` tells whether all three are there. Ask the passkey with `userVerification: 'required'` in both; a pairing whose proof lacks it gets `DID_REQUIRED`.
2. Keep `store.grants` encrypted: it holds secrets from the first pairing with such a provider on. Its keys for these grants start with `sign-in|` and `sign-in-at|`.
3. Handle the codes of the table above. In a list of grants, `signIn: true` marks the new kind; those have `did` and `addresses`.
4. When the provider begins to offer sign-in, `call` fails with `PAIRING_REQUIRED`, and the user pairs once more. The new grant takes nothing over from the old one, so finish what is open under it before.

**A provider app** turns `signIn: true` on when the consumers it knows have done so. Before that: its extension's document says whether a `RAW` statement counts, its pairing dialog shows `replaces`, and its grant store is encrypted.

**Every app**: `UCEP_VERSION` is 3. An enum value this library does not know reads as `'UNRECOGNIZED'` instead of failing the message; as an error code it arrives as `INTERNAL`.

Grants and the catalogue live in memory by default; pass `store` with your own key-value stores to keep them across restarts (the spec asks for it, for grants of the old kind together with a stable libp2p key).

## Tests

```bash
npm test
```

- the spec's test vectors (invitation URI, transcripts, proofs, codes, DID signatures; statements, sign-ins and replacements, on both sides; the commitment and the DID proof of a pairing);
- the rules of a pairing, with and without sign-in, met by a hand-made client: what is committed to, ten pairings a window, which request is a repeat, how long an answer is repeated, a provider that begins or stops to offer sign-in;
- signing in, at a provider met by a hand-made client: wrong secret, wrong DID, statements that must be refused, replayed messages, sessions that end with their connection, statement, grant or limit, unpairing, a lost answer of a pairing;
- signing in with the library on both sides: one prompt a day over many connections, a new PeerId, a provider that moved, a peer at its address that does not hold the grant, pairing again, and all of it through a circuit relay;
- the change-over: the published 0.2.0-draft.9 as an older consumer and as an older provider;
- DID binding with fresh Ed25519 and P-256 keys, including a passkey assertion;
- two and three real libp2p nodes over the in-memory transport (Noise, Yamux, identify): discovery and manifest, scopes and error codes, idempotency, both pairing modes, a DID bound and a DID faked, revocation and unpairing, a provider going offline and an extension withdrawn;
- limits per extension: a provider stating 1 MiB and consumers with and without a limit of their own, an older provider stating none, a request over the limit failing locally, a longer length prefix refused before buffering, a limited relayed connection at 64 KiB and a generous relay carrying the stated limit;
- a P-256 `did:key` in either spelling: the uncompressed one pairs in both modes and is bound and shown in the compressed one, the compressed one still pairs, and a DID no provider could verify is refused before anything is sent;
- error data and a required DID: `data` on a failed command, dropped when too large or no JSON, a failed idempotent command run again, `DID_REQUIRED` in both pairing modes and only after a wrong proof is told;
- hardening: two peers racing for one invitation, a grant revoked while its command runs, a retry while an idempotent command still runs, the bound on kept results, approving without the code, an overlong `did:key`.

## Protobuf

`src/pb/messages.proto` is a copy of the spec's; `npm run generate` rebuilds `src/pb/messages.js` (protons, then esbuild, then one import is changed: enums are read by `src/pb/enumeration.js`, which does not fail on a value it does not know, as ucep.md §10 asks from revision 3 on).

## License

MIT
