# mfid Document Profile v1

## Schema

The DID document schema id is:

```text
https://myfield.one/v1/schemas/mfid-document.json
```

The package source schema is `schemas/mfid-document.schema.json`, checked
against the exported schema constant by this package's own tests.

## Context

The v1 profile includes the DID Core and JWS 2020 contexts. The package
does not fetch remote context documents during verification; hashes and
signatures use deterministic JSON over the concrete document object.

## Identifier Derivation

`deriveMfid({ publicKeyJwk })` derives the mfid from the normalized genesis owner
public JWK. The resulting DID is `did:mfid:<mfid>`. The private key for the
genesis owner is not part of the identifier and must not be persisted by this
package.

For a normalized P-256 public JWK (`kty`, `crv`, `x`, `y`), the `<mfid>`
is the first 32 lowercase hex characters of `SHA-256(x || y)`, where `x` and
`y` are the decoded base64url coordinate bytes.

For an ML-DSA-65 public JWK (`kty`, `alg`, `pub`), the `<mfid>` is the first
32 lowercase hex characters of SHA-256 over the UTF-8 tag `mfid-key:ML-DSA-65`,
one zero byte, and the decoded `pub` bytes. The tag separates the derivation
domains.

Only the genesis owner public key derives the identifier. Later owner updates
do not change the DID and do not need to derive the same mfid.

## Verification Methods

v1 verification methods use:

- `type`: `JsonWebKey2020`
- `controller`: the DID itself
- `publicKeyJwk`: normalized public JWK material for the owner's
  [algorithm](#algorithm-support)

`JsonWebKey2020` does not define the `AKP` key type; generic DID tooling may
not recognize ML-DSA-65 methods.

Owner ids are allocated as `#owner-0`, `#owner-1`, and so on. New owner ids are
monotonic and must not reuse any owner id that has appeared in the proof-chain
history. The first owner id is `#owner-0`.

## Algorithm Support

| Algorithm | Class | Normalized public JWK | Accepted proofs |
| --- | --- | --- | --- |
| ES256 | Classical | `kty: EC`, `crv: P-256`, `x`, `y` | `jwk.sign`, `webauthn.get` |
| ML-DSA-65 | Post-quantum | `kty: AKP`, `alg: ML-DSA-65`, `pub` | `jwk.sign` |

ML-DSA-65 uses the [RFC 9964 AKP public JWK](https://www.rfc-editor.org/rfc/rfc9964.html#section-3).
`pub` is the canonical unpadded base64url encoding of the 1,952-byte
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) public key.

The key determines the algorithm. `jwk.sign.alg` must match it exactly.
Both algorithms use the UTF-8 bytes of the lowercase hex document proof
challenge hash as the signing input. ES256 uses ECDSA with SHA-256.
ML-DSA-65 uses pure ML-DSA and the UTF-8 bytes of `mfid.document-proof.v1` as
the FIPS 204 context. The context is supplied separately to the signer and
verifier. The proof stores the raw 3,309-byte ML-DSA-65 signature in unpadded base64url.

For `webauthn.get` owner proofs, the signature algorithm is determined by the
owner method's P-256 public JWK. The proof stores WebAuthn assertion material,
not a separate `alg` field.

Future algorithm support can reuse the existing algorithm-bearing fields, such
as `publicKeyJwk.kty`, `publicKeyJwk.crv`, verification method `type`, and
`jwk.sign.alg`. Adding a new accepted algorithm still requires an explicit
profile, schema, and verifier revision. Callers must not treat unknown
verification method types, JWK curves, or proof algorithms as valid mfid v1
material. Existing ES256 documents, proofs, derivation inputs, and hashes
retain their original encoding. A verifier must not accept a chain it cannot
fully verify; a registered algorithm the runtime lacks yields
`ALGORITHM_UNAVAILABLE`.

## Verification Relationships

In v1, each active owner method is listed in:

- `authentication`
- `capabilityInvocation`
- `assertionMethod`

This simplifies owner management and lets owner proofs use one active owner
set. Future profile revisions may split these relationships or add
purpose-specific verification relationships. Callers must not infer that every
future mfid profile will use the same relationship set.

## Versioning

`version` is a monotonic number. The package verifies linear proof-chain
continuity as defined by [mfid proof-chain v1](mfid-proof-chain-v1.md).

## Hashes

Document hashes and proof challenge hashes are domain-separated. Use
`computeMfidDocumentHash` for document identity and
`computeMfidDocumentChallengeHash` for owner proof challenges.
