# Changelog

Earlier versions: see the release pull requests (`release: 0.2.0-draft.N`) and their commits.

## Unreleased

Meant for `0.3.0-draft.1`. Wire revision 3 of the specification, a draft there: signing in to a grant.

- **Signing in** (ucep-auth.md §6). A grant is opened by the DID it bound and a secret of its own, together, with a sign-in on every connection. No PeerId has to stay the same.
  - Provider: `createProvider({ signIn: true })`, off by default. Commands with a scope run on signed-in connections only, under the grant of the sign-in. Idempotency, unpairing and pairing again go by the grant. New: `sessions()`, `lastSignInAt`, `sessionsPerGrant`, `allowRawStatement`, the events `session:opened`, `session:closed` and `grant:replaced`, and `replaces` in `pairing:pending`. With it, `approve()` refuses after the invitation's end. The answer of a pairing that is over, a refusal too, is repeated to its request for two minutes, a `GRANTED` also after a restart.
  - **A grant is made when the consumer fetches it**, within two minutes from the approval, and only then does a grant it replaces end. Nobody comes, and nothing was granted. So an app that was asleep while the human approved does not lose the grant it had. `approve()` returns nothing; the event `pairing:granted` says that the grant is there.
  - **An approval that waits can be shown and taken back.** New: `approvals()` lists the pairings that were approved and have no grant yet, `deny(id)` takes such an approval back and returns whether it came in time, and the event `pairing:not-granted` says when nothing came of one, after a restart too. `cancelInvitation()` also ends a pairing that waits with the invitation, and its consumer gets `INVITATION_USED`.
  - **Turning it on revokes the grants made before**, at `start()`: they have no secret. Each consumer pairs once more. There is no way back. Open invitations end when it is turned on and when it is turned off.
  - Every pairing binds a DID that can sign in: a passkey's proof without the UV flag gets `DID_REQUIRED`. So `signDid` asks for `userVerification: 'required'`, as `signStatement` does.
  - In-band, the commitment covers the DID, so that every part of the transcript the consumer chooses is fixed before it learns `nonceP`. The consumer fetches the manifest right before step 1 to know which commitment holds.
  - Consumer: `createConsumer({ signStatement })`. The library asks for one statement per PeerId and day, within a call the app made, and signs in on every connection it uses. It sends nothing of an extension to a peer that did not prove the grant it holds for that address. New: `prepareSignIn()`, `signInReady()`, `forgetStatement()`, `signIn()`, `sessions()`, `addGrantAddress()`, `removeGrantAddress()`, `forgetGrant()`, `canSignIn`, the option `grantId` of `call` and `unpair`, the option `replace` of both pairings, the option `copied` of `pairWithInvitation`, the event `grant:address`, `store.statements`, and `error.signIn`.
  - After `REPLACE_REFUSED` the library starts no other pairing by itself: the app offers its user to pair with `replace: false`.
  - A pairing is asked for until it is answered, also when connections break; when nobody answers, until 6 minutes after the start in-band and 4 minutes after the invitation's end. `timeoutMs` holds at a provider that does not offer sign-in. New: the option `signal` of both pairings, for the app's user to end one; a grant that arrives within 3 seconds after that is kept.
  - A sign-in waits 10 seconds for the first answer of a peer.
  - A sign-in waits for the `retryAfterMs` of the provider, at most 60 seconds at a time, and the `signal` of the call ends the wait. At an address where nobody proved the grant, all waits of a call add up to 60 seconds at most, and the grant's other addresses are tried before the first one.
  - `manifestProved` in the catalogue stays once it holds: the look at a peer met for the first time, whose answer can come last and on another connection, no longer takes its place.
  - A consumer app that changes nothing works as before at every provider that does not offer sign-in. The README says what an app does to be ready, and what it keeps.
- **Pairing, at every provider** (ucep-auth.md §5):
  - What is granted is what the human was shown. While a pairing waits, a request that differs from it in any field but `timestamp` is refused: with an invitation as `INVITATION_USED`, and the pairing goes on; in-band as `COMMITMENT_MISMATCH`, and the pairing ends.
  - At most 10 in-band pairings are started per pairing window; the next one gets `RATE_LIMITED` until the human opens a new window. New: the event `pairing:window-used-up`, once per window, for the app to tell its human.
  - New: the event `pairing:waiting-full`, once per window, when three in-band pairings that wait keep a further app out. The refusal itself is as before: `RATE_LIMITED`.
  - The window closes after the first approval, not after the first grant, and that approval ends every other in-band pairing that waits, with `PAIRING_UNKNOWN`. New: the event `pairing:ended` for each one that was shown, for the app to take it off the screen. Pairings with an invitation go on.
  - A repeat is answered from the state of its pairing and not checked anew. The secret of an invitation is deleted when the human decided, and when the invitation ends unused.
  - In-band, the scopes of step 2 equal those of step 1 as a list, `nonce` is 32 bytes, and a request for another extension gets `PAIRING_UNKNOWN`.
  - `stop()` ends the pairing window and the in-band pairings that wait.
- **An unknown enum value no longer fails the message** (ucep.md §10). It reads as `'UNRECOGNIZED'`; an unknown error code reaches the app as `INTERNAL`.
- `UCEP_VERSION` is 3. A provider of revision 2 is still paired with and called as before.
- `grants()` of a provider and of a consumer, the events and a handler's `grant` never contain a secret.
- `clientDataJSON` of a passkey's assertion has to be valid UTF-8, also in the DID proof of a pairing. Before, broken bytes were read as replacement characters, and the proof failed only if they touched the type or the challenge.
- New exports: `inBandCommitment`, `checkStatement`, `statementText`, `parseStatement`, `STATEMENT_SECONDS`, `signInAsk`, `signInTranscript`, `signInProofA`, `signInProofP`, `signInProofC`, `replaceProof`, `replacedProof`.
- Dev dependency `ucep-draft9`: the published `0.2.0-draft.9`, as the older side in the tests.
- **A call no longer waits for a direct connection.** Once a minute, a call to a provider reached through a relay used to wait while libp2p tried its WebRTC addresses, six seconds each, although the relayed connection was open; between two browsers that cannot connect directly, a search stood still or failed. The call now goes over the open connection, and the direct one is tried beside it. With no connection open, the relayed address is dialled before the WebRTC ones.
  - A request over 64 KiB on a limited connection still waits for the direct try, up to 15 seconds.
  - An answer over 64 KiB on a limited connection fails with `TOO_LARGE`, as before; new is that this can happen while the direct connection is still coming up, where the call used to wait for it. Relays that grant `RELAY_BUDGET` (32 MiB) or more per connection are not affected.

## 0.2.0-draft.9 (2026-12-18)

- **A P-256 `did:key` in either spelling** (#19).
  - A passkey provider may spell its P-256 `did:key` with the uncompressed point (multicodec `0x1200`, then `0x04 ‖ x ‖ y`). The consumer now binds such a DID in the compressed spelling, the one the did:key spec and the provider use, in both pairing modes. It is the same key and the same signature.
  - New export: `canonicalDidKey(did)`.
  - A DID no provider could verify now fails the pairing before anything is sent, with `DID_SIGNATURE_INVALID`, the code the provider would answer. Before, the provider answered it after the request.
  - The provider is as strict as before.
- **`libp2p` is a dev dependency**, not a runtime one: nothing in `src/` imports it (#18).
