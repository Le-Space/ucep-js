# Changelog

Earlier versions: see the release pull requests (`release: 0.2.0-draft.N`) and their commits.

## Unreleased

## 0.2.0-draft.9 (2026-12-18)

- **A P-256 `did:key` in either spelling** (#19).
  - A passkey provider may spell its P-256 `did:key` with the uncompressed point (multicodec `0x1200`, then `0x04 ‖ x ‖ y`). The consumer now binds such a DID in the compressed spelling, the one the did:key spec and the provider use, in both pairing modes. It is the same key and the same signature.
  - New export: `canonicalDidKey(did)`.
  - A DID no provider could verify now fails the pairing before anything is sent, with `DID_SIGNATURE_INVALID`, the code the provider would answer. Before, the provider answered it after the request.
  - The provider is as strict as before.
- **`libp2p` is a dev dependency**, not a runtime one: nothing in `src/` imports it (#18).
