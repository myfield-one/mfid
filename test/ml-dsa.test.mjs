import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  appendMfidProofChainEntry,
  computeMfidDocumentChallengeHash,
  computeMfidDocumentHash,
  computeMfidProofChainEntryHash,
  createMfidDocument,
  createMfidProofChain,
  deriveMfid,
  supportsVerification,
  prepareMfidDocumentProof,
  updateMfidDocument,
  verifyMfidProfile,
} from "../dist/index.js";
import { verifyMlDsa65 } from "../dist/ml-dsa.js";

function vector(name) {
  return JSON.parse(readFileSync(new URL(`../test-vectors/${name}.json`, import.meta.url)));
}

const { policy, genesis, update, downgrade } = vector("ml-dsa/proof-chain");
const [root] = genesis.entries;
const [pq, classical] = root.document.verificationMethod;
const options = { ownerProofPolicy: policy };
const [nodeMajor, nodeMinor] = process.versions.node.split(".").map(Number);

function expectedNativeMlDsa() {
  if (nodeMajor < 24 || (nodeMajor === 24 && nodeMinor < 7)) return "missing";
  if (nodeMajor === 24 && nodeMinor === 7) return "import-only";
  return "full";
}

const nativeMlDsa = process.env.MFID_TEST_NATIVE_ML_DSA ?? expectedNativeMlDsa();
assert.ok(["missing", "import-only", "full"].includes(nativeMlDsa), "invalid MFID_TEST_NATIVE_ML_DSA");
const needsContext = { skip: nativeMlDsa !== "full" && "runtime lacks native ML-DSA verification with context" };

function profile(proofChain, entry = proofChain.entries.at(-1)) {
  return { didDocument: entry.document, proofChain };
}

function extend(entry) {
  return { ...genesis, entries: [root, entry], chainHeadHash: entry.chainHash };
}

async function rehash(entry, changes) {
  const { chainHash, ...core } = { ...entry, ...changes };
  return { ...core, chainHash: await computeMfidProofChainEntryHash(core) };
}

async function generateOwner(algorithm) {
  if (algorithm === "ML-DSA-65") {
    const { publicKey, secretKey } = ml_dsa65.keygen();
    return { publicKeyJwk: { kty: "AKP", alg: algorithm, pub: Buffer.from(publicKey).toString("base64url") }, secretKey };
  }
  const { publicKey, privateKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  return { publicKeyJwk: { kty, crv, x, y }, privateKey };
}

async function sign(document, methodId, owner, { omitContext = false } = {}) {
  const { alg, challengeHash, signingInput, context } = await prepareMfidDocumentProof(document, owner);
  const signature = alg === "ML-DSA-65"
    ? ml_dsa65.sign(signingInput, owner.secretKey, omitContext ? {} : { context })
    : await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, owner.privateKey, signingInput);
  return { type: "jwk.sign", alg, challengeHash, verificationMethod: methodId, signature: Buffer.from(signature).toString("base64url") };
}

test("ML-DSA verifier passes NIST ACVP pure external ML-DSA-65 sigVer cases", async () => {
  const { tests } = vector("ml-dsa/nist-acvp-sigver");
  for (const { tcId, pk, signature, message, context, testPassed } of tests) {
    assert.equal(
      await verifyMlDsa65(...[pk, signature, message, context].map((hex) => Buffer.from(hex, "hex"))),
      testPassed,
      `NIST ACVP sigVer case ${tcId}`
    );
  }
});

test("noble verifies a native signature with the MFID context", needsContext, async () => {
  const { signingInput, context } = await prepareMfidDocumentProof(root.document, pq);
  const { publicKey, privateKey } = await crypto.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  const signature = await crypto.subtle.sign({ name: "ML-DSA-65", context }, privateKey, signingInput);
  const rawPublic = await crypto.subtle.exportKey("raw-public", publicKey);
  assert.equal(ml_dsa65.verify(new Uint8Array(signature), signingInput, new Uint8Array(rawPublic), { context }), true);
});

test("legacy fixture bytes still derive the recorded identifier, document, challenge, and chain hashes", async () => {
  const original = vector("document-v1-create");
  const expectedProof = vector("document-v1-proof");
  const { proofChain } = vector("proof-chain-create");
  const { entry } = vector("proof-chain-update");

  assert.equal(await deriveMfid(original.document.verificationMethod[0]), original.mfid);
  assert.equal(await computeMfidDocumentHash(original.document), expectedProof.documentHash);
  assert.equal(await computeMfidDocumentChallengeHash(original.document), expectedProof.challengeHash);
  for (const { chainHash, ...core } of [{ ...proofChain.entries[0], document: original.document }, entry]) {
    assert.equal(await computeMfidDocumentHash(core.document), core.documentHash);
    assert.equal(await computeMfidProofChainEntryHash(core), chainHash);
  }
});

test("PQ-rooted mixed genesis and PQ rotation verify, with immutable full snapshots", async () => {
  const expectedMfid = createHash("sha256")
    .update("mfid-key:ML-DSA-65\0")
    .update(Buffer.from(pq.publicKeyJwk.pub, "base64url"))
    .digest("hex").slice(0, 32);
  assert.equal(await deriveMfid(pq), expectedMfid);
  assert.equal(root.document.id, `did:mfid:${expectedMfid}`);
  const recreated = await createMfidDocument({ genesisOwner: pq, additionalOwners: [classical] });
  assert.deepEqual(recreated.document, root.document);

  const builtRoot = await createMfidProofChain({ document: root.document, ownerProofs: root.proofs, policy });
  assert.deepEqual(builtRoot.proofChain, genesis);
  const next = await updateMfidDocument({
    currentDocument: root.document, currentProofChain: genesis, nextOwners: update.document.verificationMethod,
  });
  assert.deepEqual(next.document, update.document);
  const appended = await appendMfidProofChainEntry({
    previousProofChain: genesis, document: next.document, ownerProofs: update.proofs,
  });
  assert.deepEqual(appended.proofChain, extend(update));
  assert.equal((await verifyMfidProfile(profile(genesis), options)).ok, true);
  assert.equal((await verifyMfidProfile(profile(appended.proofChain), options)).ok, true);
  assert.equal((await verifyMfidProfile(profile(genesis), {
    ownerProofPolicy: { createOwnerProofs: "all-owners" },
  })).code, "INVALID_PROOF_CHAIN");
});

test("a valid classical proof cannot update a mixed owner set without previous PQ approval", async () => {
  const key = await crypto.subtle.importKey("jwk", classical.publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const proof = downgrade.proofs[0];
  assert.equal(await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(proof.signature, "base64url"), Buffer.from(proof.challengeHash)
  ), true);
  const rejected = await verifyMfidProfile(profile(extend(downgrade)), options);
  assert.equal(rejected.code, "INVALID_PROOF_CHAIN");
  assert.match(rejected.error, /previous post-quantum owner/);
  await assert.rejects(appendMfidProofChainEntry({
    previousProofChain: genesis, document: downgrade.document, ownerProofs: downgrade.proofs,
  }), /previous post-quantum owner/);
});

test("a classical DID can add a PQ owner and the retained PQ owner can authorize the next update", async () => {
  const ecOwner = await generateOwner("ES256");
  const pqOwner = await generateOwner("ML-DSA-65");
  const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner: ecOwner });
  const { proofChain } = await createMfidProofChain({
    document, ownerProofs: [await sign(document, genesisOwnerMethodId, ecOwner)], policy,
  });
  const mixed = (await updateMfidDocument({
    currentDocument: document, currentProofChain: proofChain, nextOwners: [ecOwner, pqOwner],
  })).document;
  const [ecId, pqId] = mixed.authentication;
  const mixedProofChain = (await appendMfidProofChainEntry({
    previousProofChain: proofChain, document: mixed,
    ownerProofs: [await sign(mixed, ecId, ecOwner), await sign(mixed, pqId, pqOwner)],
  })).proofChain;
  const pqOnly = (await updateMfidDocument({
    currentDocument: mixed, currentProofChain: mixedProofChain, nextOwners: [pqOwner],
  })).document;
  const result = await appendMfidProofChainEntry({
    previousProofChain: mixedProofChain, document: pqOnly, ownerProofs: [await sign(pqOnly, pqId, pqOwner)],
  });
  assert.equal(pqOnly.id, document.id);
  assert.equal((await verifyMfidProfile(profile(result.proofChain), options)).ok, true);
});

test("proof preparation returns owner-specific signing bytes and ML-DSA context", async () => {
  const prepared = await prepareMfidDocumentProof(update.document, pq);
  assert.equal(prepared.alg, "ML-DSA-65");
  assert.equal(Buffer.from(prepared.signingInput).toString("utf8"), prepared.challengeHash);
  assert.equal(Buffer.from(prepared.context).toString("utf8"), "mfid.document-proof.v1");
  await assert.rejects(prepareMfidDocumentProof(root.document), /signer.publicKeyJwk required/);
  const ecPrepared = await prepareMfidDocumentProof(update.document, classical);
  assert.equal(ecPrepared.alg, "ES256");
  assert.equal(ecPrepared.challengeHash, prepared.challengeHash);
  assert.equal(ecPrepared.context, undefined);
});

test("ML-DSA proof without the profile context is rejected", async () => {
  const owner = await generateOwner("ML-DSA-65");
  const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner: owner });
  const proof = await sign(document, genesisOwnerMethodId, owner, { omitContext: true });
  const { proofChain } = await createMfidProofChain({ document, ownerProofs: [proof], policy });
  const rejected = await verifyMfidProfile(profile(proofChain), options);
  assert.equal(rejected.code, "INVALID_PROOF_CHAIN");
  assert.match(rejected.error, /signature verification failed/);
});

test("invalid key shapes, algorithm mismatches, and unknown algorithms fail closed", async () => {
  for (const invalid of [
    { ...pq.publicKeyJwk, alg: "ES256" },
    { ...pq.publicKeyJwk, alg: undefined },
    { ...pq.publicKeyJwk, priv: "test" },
    { ...pq.publicKeyJwk, pub: pq.publicKeyJwk.pub.slice(0, -1) },
    { ...pq.publicKeyJwk, pub: pq.publicKeyJwk.pub + "=" },
    { ...pq.publicKeyJwk, pub: pq.publicKeyJwk.pub.slice(0, -1) + "B" },
  ]) {
    await assert.rejects(createMfidDocument({ genesisOwner: { publicKeyJwk: invalid } }));
  }
  await assert.rejects(createMfidDocument({ genesisOwner: pq, additionalOwners: [pq] }), /duplicate owner public key/);

  for (const signature of [root.proofs[0].signature.slice(1), root.proofs[0].signature + "="]) {
    const malformed = { ...root.proofs[0], signature };
    await assert.rejects(createMfidProofChain({ document: root.document, ownerProofs: [malformed], policy }), /signature encoding/);
  }

  const unknown = structuredClone(genesis);
  unknown.entries[0].document.verificationMethod[0].publicKeyJwk.alg = "ML-DSA-44";
  assert.equal((await verifyMfidProfile(profile(unknown), options)).code, "UNSUPPORTED_ALGORITHM");
  const unknownHistory = structuredClone(extend(update));
  unknownHistory.entries[0].document.verificationMethod[0].publicKeyJwk.alg = "ML-DSA-44";
  assert.equal((await verifyMfidProfile(profile(unknownHistory), options)).code, "UNSUPPORTED_ALGORITHM");

  for (const [alg, code] of [["ES256", "INVALID_PROOF_CHAIN"], ["ML-DSA-44", "UNSUPPORTED_ALGORITHM"]]) {
    const changed = await rehash(root, { proofs: [{ ...root.proofs[0], alg }] });
    const chain = { ...genesis, entries: [changed], chainHeadHash: changed.chainHash };
    assert.equal((await verifyMfidProfile(profile(chain), options)).code, code);
  }
});

test("document pin accepts independently signed copies of a state and rejects a different state or rollback", async () => {
  const owner = await generateOwner("ES256");
  const additionalOwner = await generateOwner("ES256");
  const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner: owner });
  async function createSignedGenesis() {
    return createMfidProofChain({
      document, ownerProofs: [await sign(document, genesisOwnerMethodId, owner)], policy,
    });
  }
  const original = await createSignedGenesis();
  const independentlySigned = await createSignedGenesis();
  assert.notEqual(original.chainHeadHash, independentlySigned.chainHeadHash);

  async function authorizeUpdate(previousProofChain, nextOwners) {
    const next = (await updateMfidDocument({ currentDocument: document, currentProofChain: previousProofChain, nextOwners })).document;
    return appendMfidProofChainEntry({
      previousProofChain, document: next, ownerProofs: [await sign(next, genesisOwnerMethodId, owner)],
    });
  }
  const updated = await authorizeUpdate(independentlySigned.proofChain, [owner, additionalOwner]);
  const alternative = await authorizeUpdate(original.proofChain, [owner]);
  const verify = (chain, pinned) => verifyMfidProfile(profile(chain), { ...options, pinned });
  const pin = (entry) => ({ version: entry.version, documentHash: entry.documentHash });

  assert.equal((await verify(original.proofChain, pin(original.entry))).ok, true);
  assert.equal((await verify(independentlySigned.proofChain, pin(original.entry))).ok, true);
  assert.equal((await verify(updated.proofChain, pin(original.entry))).ok, true);
  assert.equal((await verify(original.proofChain, pin(updated.entry))).code, "NOT_DESCENDANT");
  assert.equal((await verify(alternative.proofChain, pin(original.entry))).ok, true);
  assert.equal((await verify(alternative.proofChain, pin(updated.entry))).code, "NOT_DESCENDANT");
  assert.equal((await verify(updated.proofChain, { ...pin(original.entry), version: 0 })).code, "VERIFY_ERROR");
});

test("WebAuthn options are required when an otherwise valid profile includes a WebAuthn proof", async () => {
  const owner = await generateOwner("ES256");
  const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner: owner });
  const challengeHash = await computeMfidDocumentChallengeHash(document);
  const origin = "https://myfield.one";
  const clientData = Buffer.from(JSON.stringify({
    type: "webauthn.get", origin, challenge: Buffer.from(challengeHash, "hex").toString("base64url"),
  }));
  const rpIdHash = createHash("sha256").update("myfield.one").digest();
  const authenticatorData = Buffer.concat([rpIdHash, Buffer.from([0x05, 0, 0, 0, 0])]);
  const signedData = Buffer.concat([authenticatorData, createHash("sha256").update(clientData).digest()]);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, owner.privateKey, signedData);
  const ownerProofs = [{
    type: "webauthn.get", verificationMethod: genesisOwnerMethodId, challengeHash,
    clientDataJSON: clientData.toString("base64url"),
    authenticatorData: authenticatorData.toString("base64url"),
    signature: Buffer.from(signature).toString("base64url"),
  }];
  const { proofChain } = await createMfidProofChain({ document, ownerProofs, policy });
  assert.match((await verifyMfidProfile(profile(proofChain), options)).error, /webauthn.*required/);
  assert.equal((await verifyMfidProfile(profile(proofChain), {
    ...options, webauthn: { allowedOrigins: [origin], allowedRpIds: ["myfield.one"] },
  })).ok, true);
});

async function withoutOptionalDependency(t) {
  const directory = mkdtempSync(join(tmpdir(), "mfid-no-noble-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  cpSync(new URL("../dist/", import.meta.url), directory, { recursive: true });
  writeFileSync(join(directory, "package.json"), '{"type":"module"}');
  return import(pathToFileURL(join(directory, "index.js")));
}

test("native-only and optional noble installations report the expected capability", async (t) => {
  const nativeOnly = await withoutOptionalDependency(t);
  assert.equal(await nativeOnly.supportsVerification("ML-DSA-65"), nativeMlDsa === "full");
  if (nativeMlDsa === "import-only") {
    const key = await crypto.subtle.importKey(
      "raw-public", Buffer.from(pq.publicKeyJwk.pub, "base64url"), "ML-DSA-65", false, ["verify"]
    );
    assert.equal(key.algorithm.name, "ML-DSA-65");
  }
  assert.equal(await supportsVerification("ML-DSA-65"), true);
  assert.equal(await supportsVerification("ES256"), true);
  assert.equal(await supportsVerification("ML-DSA-44"), false);
  assert.equal((await verifyMfidProfile(profile(genesis), options)).ok, true);
});

test("a native signature rejection does not try noble", needsContext, async (t) => {
  assert.equal(await supportsVerification("ML-DSA-65"), true);
  t.mock.method(crypto.subtle, "verify", async () => false);
  const result = await verifyMfidProfile(profile(genesis), options);
  assert.equal(result.code, "INVALID_PROOF_CHAIN");
  assert.match(result.error, /signature verification failed/);
});

test("capability failure is cached and returns ALGORITHM_UNAVAILABLE with neither backend", async (t) => {
  const nativeOnly = await withoutOptionalDependency(t);
  const { subtle } = crypto;
  const originalImportKey = subtle.importKey.bind(subtle);
  let imports = 0;
  t.mock.method(subtle, "importKey", (format, keyData, ...rest) => {
    if (format === "raw-public") {
      imports++;
      throw new DOMException("ML-DSA-65 unavailable", "NotSupportedError");
    }
    return originalImportKey(format, keyData, ...rest);
  });
  assert.deepEqual(await Promise.all([
    nativeOnly.supportsVerification("ML-DSA-65"), nativeOnly.supportsVerification("ML-DSA-65"),
  ]), [false, false]);
  const rejected = await nativeOnly.verifyMfidProfile(profile(extend(update)), {
    ...options, pinned: { version: 1, documentHash: "0".repeat(64) },
  });
  assert.equal(rejected.code, "ALGORITHM_UNAVAILABLE");
  assert.equal(imports, 1);
});
