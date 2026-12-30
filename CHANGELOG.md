# Changelog

Earlier versions: see the release pull requests (`release: 0.2.0-draft.N`) and their commits.

## Unreleased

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
