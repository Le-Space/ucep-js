# Changelog

Earlier versions: see the release pull requests (`release: 0.2.0-draft.N`) and their commits.

## Unreleased

Meant for `0.3.0-draft.1`. Wire revision 3 of the specification, a draft there: signing in to a grant.

- **Signing in** (ucep-auth.md §6). A grant is opened by the DID it bound and a secret of its own, together, with a sign-in on every connection. No PeerId has to stay the same.
  - Provider: `createProvider({ signIn: true })`, off by default. Commands with a scope run on signed-in connections only, under the grant of the sign-in. Idempotency, unpairing and pairing again go by the grant. New: `sessions()`, `lastSignInAt`, `sessionsPerGrant`, `allowRawStatement`, the events `session:opened`, `session:closed` and `grant:replaced`, and `replaces` in `pairing:pending`. With it, `approve()` makes the grant at once and returns it, refuses after the invitation's end, and approves exactly what `pairing:pending` showed: a request that differs from it is refused.
  - **Turning it on revokes the grants made before**, at `start()`: they have no secret. Each consumer pairs once more. There is no way back.
  - Consumer: `createConsumer({ signStatement })`. The library asks for one statement per PeerId and day, within a call the app made, and signs in on every connection it uses. It sends nothing of an extension to a peer that did not prove the grant it holds for that address. New: `prepareSignIn()`, `signInReady()`, `forgetStatement()`, `signIn()`, `sessions()`, `addGrantAddress()`, `removeGrantAddress()`, `forgetGrant()`, `canSignIn`, the option `grantId` of `call` and `unpair`, the option `replace` of both pairings, the event `grant:address`, `store.statements`, and `error.signIn`.
  - A consumer app that changes nothing works as before at every provider that does not offer sign-in. The README says what an app does to be ready, and what it keeps.
- **An unknown enum value no longer fails the message** (ucep.md §10). It reads as `'UNRECOGNIZED'`; an unknown error code reaches the app as `INTERNAL`.
- `UCEP_VERSION` is 3. A provider of revision 2 is still paired with and called as before.
- `grants()` of a provider and of a consumer, the events and a handler's `grant` never contain a secret.
- `clientDataJSON` of a passkey's assertion has to be valid UTF-8, also in the DID proof of a pairing. Before, broken bytes were read as replacement characters, and the proof failed only if they touched the type or the challenge.
- New exports: `checkStatement`, `statementText`, `parseStatement`, `STATEMENT_SECONDS`, `signInAsk`, `signInTranscript`, `signInProofA`, `signInProofP`, `signInProofC`, `replaceProof`, `replacedProof`.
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
