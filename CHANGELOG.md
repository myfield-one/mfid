# Changelog

## 0.10.0-alpha.0

- Add ML-DSA-65 Owner proofs, AKP public keys, and algorithm-aware DID
  derivation. Verification prefers WebCrypto with optional noble fallback.
- Require a previous PQ Owner proof when the previous document has a PQ Owner.
- Add document-state pinning and `supportsVerification`. Require WebAuthn
  options only for chains with WebAuthn proofs.

### Upgrade from 0.9.0

- Signed ES256 v1 profiles verify as-is.
- Pass the signing Owner's `{ publicKeyJwk }` to
  `prepareMfidDocumentProof(document, signer)`.
- Deploy `@myfield/mfid@0.10.0` to clients and services that verify the profile
  before adding an ML-DSA-65 Owner. Version `0.9.0` cannot verify chains with
  past or present ML-DSA-65 Owners.

## 0.9.0

First public release.

- `did:mfid` v1 DID document profile: identifier derivation from the genesis
  owner P-256 public key, `JsonWebKey2020` verification methods, monotonic
  document versioning.
- v1 proof-chain: genesis creation (`all-owners` / `first-owner-only`
  policy), owner updates (current + next-state owner proof coverage),
  linear chain-head verification.
- Owner proof verification for `jwk.sign` (ES256) and `webauthn.get`.
- Deterministic JSON and hashing helpers (`canonicalJson`, `sha256Hex`,
  document/challenge hashes).
- JSON schemas and cross-implementation test vectors for the v1 document
  and proof-chain profile.
- Minimal example (`examples/minimal.mjs`) with optional
  `MFID_EXAMPLE_PRINT_PROFILE=1` support to print the generated profile
  before the verification result.
