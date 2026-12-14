import { Buffer } from "node:buffer";
import {
  createMfidDocument,
  createMfidProofChain,
  prepareMfidDocumentProof,
  verifyMfidProfile,
} from "../dist/index.js";

const algorithm = "ML-DSA-65";
const { publicKey, privateKey } = await crypto.subtle.generateKey(
  algorithm,
  false,
  ["sign", "verify"]
);
const rawPublicKey = await crypto.subtle.exportKey("raw-public", publicKey);
const genesisOwner = {
  publicKeyJwk: {
    kty: "AKP",
    alg: algorithm,
    pub: Buffer.from(rawPublicKey).toString("base64url"),
  },
};

const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner });
const { alg, challengeHash, signingInput, context } = await prepareMfidDocumentProof(document, genesisOwner);
const signature = await crypto.subtle.sign({ name: alg, context }, privateKey, signingInput);

const policy = { createOwnerProofs: "all-owners" };
const { proofChain } = await createMfidProofChain({
  document,
  ownerProofs: [{
    type: "jwk.sign",
    verificationMethod: genesisOwnerMethodId,
    challengeHash,
    alg,
    signature: Buffer.from(signature).toString("base64url"),
  }],
  policy,
});

const verified = await verifyMfidProfile(
  { didDocument: document, proofChain },
  { ownerProofPolicy: policy }
);
if (!verified.ok) throw new Error(`${verified.code}: ${verified.error}`);

console.log(JSON.stringify({
  verified: true,
  alg,
  did: verified.did,
  documentHash: verified.documentHash,
  chainHeadHash: verified.chainHeadHash,
}, null, 2));
