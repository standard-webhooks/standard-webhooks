import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_dsa65 as webcryptoMlDsa65 } from "@noble/post-quantum/webcrypto.js";

export const MLDSA_CONTEXT = "standard-webhooks/v3h";
export const MLDSA_SIGNATURE_PREFIX = "v3h,";
export const MLDSA_PUBLIC_KEY_PREFIX = "whpqpk_";
export const MLDSA_SECRET_KEY_PREFIX = "whpqsk_";
export const MLDSA_PUBLIC_KEY_LENGTH = 1952;
export const MLDSA_SEED_LENGTH = 32;
export const MLDSA_SIGNATURE_LENGTH = 3309;
export const MLDSA_SIGNATURE_BASE64_LENGTH = 4412;

export type MlDsaProvider = "auto" | "native" | "portable";
export type ResolvedMlDsaProvider = "native" | "portable";

export interface PortableKeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

const MLDSA_CONTEXT_BYTES = new TextEncoder().encode(MLDSA_CONTEXT);

function errorDetail(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  return String(error);
}

function signingError(error: unknown): Error {
  return new Error(`ML-DSA-65 signing failed: ${errorDetail(error)}`);
}

function publicKeyError(error: unknown): Error {
  return new Error(`ML-DSA-65 public key derivation failed: ${errorDetail(error)}`);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// Native WebCrypto ML-DSA-65 can reject a non-empty context on some runtimes.
// Probe the full operation with the fixed context before auto selects native.
async function probeNative(): Promise<boolean> {
  try {
    const keys = await webcryptoMlDsa65.keygen();
    const message = Uint8Array.of(1, 2, 3);
    const context = MLDSA_CONTEXT_BYTES;
    const signature = await webcryptoMlDsa65.sign(message, keys.secretKey, { context });
    const tampered = signature.slice();
    tampered[0] ^= 1;
    const publicKey = await webcryptoMlDsa65.getPublicKey(keys.secretKey);
    return (
      bytesEqual(publicKey, keys.publicKey) &&
      (await webcryptoMlDsa65.verify(signature, message, keys.publicKey, { context })) &&
      !(await webcryptoMlDsa65.verify(tampered, message, keys.publicKey, { context }))
    );
  } catch {
    return false;
  }
}

let nativeProbe: Promise<boolean> | undefined;

function supportsNative(): Promise<boolean> {
  nativeProbe ??= probeNative();
  return nativeProbe;
}

export async function resolveMlDsaProvider(
  provider: MlDsaProvider
): Promise<ResolvedMlDsaProvider> {
  if (provider === "portable") {
    return "portable";
  }
  if (provider === "native") {
    return "native";
  }
  return (await supportsNative()) ? "native" : "portable";
}

export function portableMlDsaKeyPair(seed: Uint8Array): PortableKeyPair {
  try {
    const keys = ml_dsa65.keygen(seed);
    return { secretKey: keys.secretKey, publicKey: keys.publicKey };
  } catch (error) {
    throw publicKeyError(error);
  }
}

export function portableMlDsaSign(
  content: Uint8Array,
  secretKey: Uint8Array
): Uint8Array {
  try {
    return ml_dsa65.sign(content, secretKey, { context: MLDSA_CONTEXT_BYTES });
  } catch (error) {
    throw signingError(error);
  }
}

export function portableMlDsaVerify(
  signature: Uint8Array,
  content: Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    return ml_dsa65.verify(signature, content, publicKey, {
      context: MLDSA_CONTEXT_BYTES,
    });
  } catch {
    return false;
  }
}

export async function nativeMlDsaPublicKey(seed: Uint8Array): Promise<Uint8Array> {
  try {
    return await webcryptoMlDsa65.getPublicKey(seed);
  } catch (error) {
    throw publicKeyError(error);
  }
}

export async function nativeMlDsaSign(
  content: Uint8Array,
  seed: Uint8Array
): Promise<Uint8Array> {
  try {
    return await webcryptoMlDsa65.sign(content, seed, { context: MLDSA_CONTEXT_BYTES });
  } catch (error) {
    throw signingError(error);
  }
}

async function nativeMlDsaVerify(
  signature: Uint8Array,
  content: Uint8Array,
  publicKey: Uint8Array
): Promise<boolean> {
  try {
    return await webcryptoMlDsa65.verify(signature, content, publicKey, {
      context: MLDSA_CONTEXT_BYTES,
    });
  } catch {
    return false;
  }
}

export async function verifyMlDsa(
  signature: Uint8Array,
  content: Uint8Array,
  publicKey: Uint8Array,
  provider: ResolvedMlDsaProvider
): Promise<boolean> {
  if (provider === "native") {
    return await nativeMlDsaVerify(signature, content, publicKey);
  }
  return portableMlDsaVerify(signature, content, publicKey);
}
