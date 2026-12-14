# TypeScript API

The package exports pure helpers. It does not perform network I/O, storage, UI,
or account registration.

## Document Helpers

- `createMfidDocument(input)`
- `updateMfidDocument(input)`
- `prepareMfidDocumentProof(document, signer)`
- `deriveMfid({ publicKeyJwk })`
- `supportsVerification(algorithm)`
- `computeMfidDocumentHash(document)`
- `computeMfidDocumentChallengeHash(document)`

`createMfidDocument` allocates owner ids and returns the DID, mfid, document,
and genesis owner method id. `updateMfidDocument` builds the next document but
does not decide product authorization policy.
Both accept normalized ES256 and ML-DSA-65 public JWKs.

`prepareMfidDocumentProof` returns `documentHash`, `proofPayload`,
`challengeHash`, `alg`, and UTF-8 `signingInput`. For ML-DSA-65, pass the
returned `signingInput` and `context` bytes to the signer. Pass the signing
owner as `{ publicKeyJwk }`, including when that owner is removed by the update.

`supportsVerification(algorithm)` returns `Promise<boolean>` and caches the
result per WebCrypto instance. Check it in the deployed client or service
before accepting profiles with ML-DSA-65 owners. The helper checks public-key
import for ES256 and context-bound proof verification for ML-DSA-65.
ML-DSA-65 tries native WebCrypto first, then optional noble. Unregistered
algorithms return `false`.

## Proof-Chain Helpers

- `createMfidProofChain(input)`
- `appendMfidProofChainEntry(input)`
- `verifyMfidProfile(profile, options)`

`createMfidProofChain` requires caller-supplied owner proofs and an explicit
creation policy. `appendMfidProofChainEntry` requires proofs for the new
document state and checks entry structure and proof coverage against the
previous entry. Call `verifyMfidProfile` to verify the full chain and its
cryptographic proofs.

## Verification Options

- `ownerProofPolicy.createOwnerProofs` is required.
- `webauthn.allowedRpIds` and `webauthn.allowedOrigins` are required when the
  chain includes `webauthn.get` proofs.
- `pinned: { version, documentHash }` optionally requires the verified chain
  to contain a trusted document state for the same DID. Provide its positive
  integer version and 64-character lowercase hex document hash.

Authenticator extension data is rejected by default. Set
`allowAuthenticatorExtensions: true` only when the caller has a documented
reason to accept extension output.

After verifying and accepting a profile, save the pin in trusted storage
under the verified DID. Supply the last accepted pin when verifying updates.

```ts
const result = await verifyMfidProfile(profile, {
  ownerProofPolicy: { createOwnerProofs: "all-owners" },
  pinned: previousPin,
});

if (result.ok) {
  await savePin(result.did, {
    version: result.currentDocument.version,
    documentHash: result.documentHash,
  });
}
```

## Canonical JSON

- `canonicalJson(value)`
- `sha256Hex(value)`

Only JSON-compatible values are accepted. Object keys are sorted
deterministically.

## Schema Constants

- `MFID_DOCUMENT_V1_SCHEMA_ID`
- `MFID_PROOF_CHAIN_V1_SCHEMA_ID`
- `MFID_DOCUMENT_V1_SCHEMA`
- `MFID_PROOF_CHAIN_V1_SCHEMA`

The schema constants are the source for package schemas and API schema
snapshots.

## Errors

The public API throws `Error` for construction failures and returns structured
verification failures from `verifyMfidProfile`. Callers should not match thrown
message text as a stable compatibility contract.

Algorithm and continuity failures have these codes:

| Code | Meaning |
| --- | --- |
| `UNSUPPORTED_ALGORITHM` | A key or JWK proof refers to an unregistered algorithm. |
| `ALGORITHM_UNAVAILABLE` | The running client or service lacks verification support for an algorithm required by the chain. |
| `NOT_DESCENDANT` | A valid candidate is older than the pin or lacks the pinned document at its version. |
