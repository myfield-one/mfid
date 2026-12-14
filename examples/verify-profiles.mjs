import { readFileSync } from "node:fs";
import { verifyMfidProfile } from "../dist/index.js";

function readJson(path) {
  return JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
}

const profiles = [
  { alg: "ES256", path: "./es256-profile.json" },
  { alg: "ML-DSA-65", path: "./ml-dsa-profile.json" },
];

const results = [];
for (const { alg, path } of profiles) {
  const { didDocument, proofChain, policy } = readJson(path);
  const result = await verifyMfidProfile({ didDocument, proofChain }, { ownerProofPolicy: policy });
  if (!result.ok) throw new Error(`${alg}: ${result.code}: ${result.error}`);
  results.push({ alg, did: result.did, verified: true });
}

console.log(JSON.stringify(results, null, 2));
