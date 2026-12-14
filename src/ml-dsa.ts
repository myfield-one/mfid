export const ML_DSA_65 = "ML-DSA-65";
export const ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;
export const ML_DSA_65_SIGNATURE_LENGTH = 3309;

// NIST ACVP ML-DSA sigVer, group 3, case 32 (see docs/test-vectors.md).
const PROBE_PUBLIC_KEY =
  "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" +
  "Srg=";
const PROBE_SIGNATURE =
  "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" +
  "AAAABgwPFRkg";
const PROBE_CONTEXT =
  "JvZifPBJrmD3fhUaUGLQe7r2fgAdJzVQ277JlAPHziiHz39m7Cs7yHWPSUGxO3LHLOwHGbGMNKZdT6csESPwQcDGVcIq/GfCEDCN" +
  "Us2Tn4Pr27j0CI7v3JGpY1TuTPgC4hfUUL5eo+TgEKihacZPwKOVeAom0liUFxQgzeFI07jR9xkdVEMZZOXex2EjB/Gyd0WdwQTJ" +
  "+fw0KZTYwonDp3LLqVt5xwZAV33TH8+Nvavs41el8EWEelKS5FqEceK5/pbv4bPelc7qjQeIREuPGYMYSaVDwj5hrQ==";
const PROBE_MESSAGE =
  "Qw==";

type ModernSubtleCrypto = SubtleCrypto & {
  importKey(
    format: "raw-public",
    keyData: Uint8Array,
    algorithm: string,
    extractable: boolean,
    keyUsages: KeyUsage[]
  ): Promise<CryptoKey>;
};

function importPublicKey(subtle: SubtleCrypto, publicKey: Uint8Array): Promise<CryptoKey> {
  return (subtle as ModernSubtleCrypto).importKey("raw-public", publicKey, ML_DSA_65, false, ["verify"]);
}

async function probeNativeMlDsa65(subtle: SubtleCrypto): Promise<void> {
  const key = await importPublicKey(subtle, decodeProbeBytes(PROBE_PUBLIC_KEY));
  const signature = decodeProbeBytes(PROBE_SIGNATURE);
  const message = decodeProbeBytes(PROBE_MESSAGE);
  const context = decodeProbeBytes(PROBE_CONTEXT);
  const verifiesWithContext = await verifyWithContext(subtle, key, signature, message, context);
  const verifiesWithoutContext = await subtle.verify(ML_DSA_65, key, signature, message);
  if (!verifiesWithContext || verifiesWithoutContext) {
    throw new Error("ML-DSA-65 verification with context is unavailable");
  }
}

function decodeProbeBytes(base64: string): Uint8Array {
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
}

async function verifyNativeMlDsa65(
  subtle: SubtleCrypto,
  publicKey: Uint8Array,
  signature: Uint8Array,
  input: Uint8Array,
  context: Uint8Array
): Promise<boolean> {
  const key = await importPublicKey(subtle, publicKey);
  return verifyWithContext(subtle, key, signature, input, context);
}

function verifyWithContext(
  subtle: SubtleCrypto,
  key: CryptoKey,
  signature: Uint8Array,
  input: Uint8Array,
  context: Uint8Array
): Promise<boolean> {
  const algorithm = { name: ML_DSA_65, context };
  return subtle.verify(algorithm, key, signature, input);
}

type Verifier = (
  publicKey: Uint8Array,
  signature: Uint8Array,
  input: Uint8Array,
  context: Uint8Array
) => Promise<boolean>;

export class MlDsaUnavailableError extends Error {
  constructor() {
    super("ML-DSA-65 verification with context is unavailable");
  }
}

const verifiers = new WeakMap<SubtleCrypto, Promise<Verifier>>();

function getVerifier(subtle: SubtleCrypto): Promise<Verifier> {
  let verifier = verifiers.get(subtle);
  if (!verifier) {
    verifier = selectVerifier(subtle);
    verifiers.set(subtle, verifier);
  }
  return verifier;
}

async function selectVerifier(subtle: SubtleCrypto): Promise<Verifier> {
  try {
    await probeNativeMlDsa65(subtle);
  } catch {
    return loadNobleVerifier();
  }
  return verifyNativeMlDsa65.bind(undefined, subtle);
}

async function loadNobleVerifier(): Promise<Verifier> {
  try {
    const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
    const key = decodeProbeBytes(PROBE_PUBLIC_KEY);
    const signature = decodeProbeBytes(PROBE_SIGNATURE);
    const message = decodeProbeBytes(PROBE_MESSAGE);
    const context = decodeProbeBytes(PROBE_CONTEXT);
    if (ml_dsa65.verify(signature, message, key, { context }) && !ml_dsa65.verify(signature, message, key)) {
      return async (publicKey, proof, input, proofContext) =>
        ml_dsa65.verify(proof, input, publicKey, { context: proofContext });
    }
  } catch {
    throw new MlDsaUnavailableError();
  }
  throw new MlDsaUnavailableError();
}

export async function probeMlDsa65(subtle: SubtleCrypto): Promise<void> {
  await getVerifier(subtle);
}

export async function verifyMlDsa65(
  publicKey: Uint8Array,
  signature: Uint8Array,
  input: Uint8Array,
  context: Uint8Array
): Promise<boolean> {
  if (signature.length !== ML_DSA_65_SIGNATURE_LENGTH) return false;
  const verify = await getVerifier(crypto.subtle);
  return verify(publicKey, signature, input, context);
}
