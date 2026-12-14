# Test Vectors

Test vectors live in `test-vectors/` and are intended for cross-implementation
checks.

## Files

- `document-v1-create.json`: genesis document creation fixture.
- `document-v1-proof.json`: document proof payload and challenge hash fixture.
- `proof-chain-create.json`: genesis proof-chain fixture.
- `proof-chain-update.json`: owner update fixture.
- `webauthn-proof.json`: WebAuthn owner proof fixture.
- [`ml-dsa/proof-chain.json`](../test-vectors/ml-dsa/proof-chain.json)
  contains a mixed ML-DSA-65 and ES256 genesis, a valid post-quantum owner
  rotation, and a classical-only update that must fail owner coverage.
- [`ml-dsa/nist-acvp-sigver.json`](../test-vectors/ml-dsa/nist-acvp-sigver.json)
  combines inputs and expected results for cases 32, 33, 40, and 44 of
  group 3 in the [NIST ACVP FIPS 204 sigVer data](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204).
  These are pure external ML-DSA-65 cases. Case 32 also serves as the runtime
  probe.

## Verification

The tests read the committed vectors and compare their results with the
recorded values using the backend available on the test runtime:

```sh
npm run test
```

## Compatibility Notes

The vectors cover the mfid v1 DID document and proof-chain profile. Product
registration policy and application authorization records are outside this
package.
