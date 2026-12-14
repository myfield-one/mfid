# mfid

`mfid` is the `did:mfid` v1 DID method/profile package.

Status: 1.0 preview. `0.9.0` reflects our assessment that the v1 design has
reached its baseline shape; minor adjustments are still possible before 1.0
based on community feedback and real-world use, and 1.0 will freeze the
API/protocol, with later versions extending it while keeping compatibility.

## Purpose

mfid provides a DID profile for identities owned by control of active owner
private keys, typically generated and held by user devices or authenticators,
without requiring a central registry. The identifier is derived from the
genesis owner key, while the current trusted state is proven by a DID document
and proof-chain verified together.

An mfid profile can rotate owner keys without changing its DID. A DID document
is trusted only when it verifies against its proof-chain. Applications can
build registration and authorization flows on top of mfid, while
product-specific policy remains outside the DID method core.

mfid v1 is intended to serve as a personal security root for a user's network of
owner devices. It is not intended to be used as a public identifier
across applications or third-party services.

## What Is In Scope

- `did:mfid:<mfid>` v1 identifier derivation and DID document creation.
- A narrow DID Core-compatible document profile using `JsonWebKey2020` and
  `publicKeyJwk`.
- Method-specific proof-chain creation, append, and verification.
- Deterministic JSON and hash helpers used by the v1 profile.
- ES256 and ML-DSA-65 owner proofs via `jwk.sign`, and ES256 proofs via
  `webauthn.get`.
- Optional document-state pinning against rollback and conflicting snapshots.
- JSON schema snapshots and cross-implementation test vectors.

## What Is Out Of Scope

- Product registration policy, bootstrap artifacts, grants, sessions, and UI.
- Resolver hosting, registry writes, and network transport.

## Install

```sh
npm install @myfield/mfid
```

## Examples

From a repository checkout, install development dependencies and verify two
pre-signed profiles offline:

```sh
npm ci
npm run example:verify
```

| Command | What it shows |
| --- | --- |
| `npm run example:verify` | Verify the [ES256](examples/es256-profile.json) and [ML-DSA-65](examples/ml-dsa-profile.json) profiles. |
| `npm run example:minimal` | Create and verify an [ES256 genesis profile](examples/minimal.mjs). |
| `npm run example:ml-dsa` | Create an [ML-DSA-65 genesis profile](examples/ml-dsa.mjs) and sign with the required context. |

Set `MFID_EXAMPLE_PRINT_PROFILE=1` with `example:minimal` to print the generated
profile. See the [TypeScript API](docs/api.md) for integration and the
[upgrade notes](https://github.com/myfield-one/mfid/blob/main/CHANGELOG.md)
for changes since `0.9.0`.

## Runtime Support

| Operation | Node.js support |
| --- | --- |
| ES256 profiles | 20+ |
| ML-DSA-65 verification | Native WebCrypto on 24.8+, or optional noble on 20.19+ |
| Native ML-DSA-65 signing in the example | 24.8+ |

ML-DSA-65 verification prefers native WebCrypto with non-empty contexts and
falls back to optional
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).
Install with `--omit=optional` for native-only verification. Browser builds
using the fallback resolve noble through a bundler or import map.

Use `supportsVerification("ML-DSA-65")` to check each deployment's
ability to verify proofs. The application generates keys and signs proofs
with its signing backend. Node implements the
[WICG ML-DSA WebCrypto API](https://wicg.github.io/webcrypto-modern-algos/#ml-dsa)
as experimental.

## Documentation

Specification:

- [DID method specification](docs/mfid-did-method-spec.md)
- [mfid document profile v1](docs/mfid-document-profile-v1.md)
- [mfid proof-chain v1](docs/mfid-proof-chain-v1.md)

Reference:

- [TypeScript API](docs/api.md)
- [Test vectors](docs/test-vectors.md)

Considerations:

- [Security and privacy](docs/security-privacy.md)
