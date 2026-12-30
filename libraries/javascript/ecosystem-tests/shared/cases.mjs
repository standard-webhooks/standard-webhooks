// The cases every ecosystem project runs against the packed library.
//
// This file takes the library as an argument rather than importing it, so each project imports
// `standardwebhooks` its own way (require, import, a bundler, Deno, ...) and then hands it in.
// It only uses globals that every runtime has (TextEncoder, Uint8Array, Date), no Node built-ins.

import {
  MLDSA_JSON_VECTOR,
  MLDSA_PRIMARY_PUBLIC,
  MLDSA_PRIMARY_SECRET,
  MLDSA_ROTATED_PUBLIC,
  MLDSA_ROTATED_SECRET,
} from "./mldsa-vectors.mjs";

const SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const MSG_ID = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const PAYLOAD = '{"test": 2432232314}';
const FIXED_TIMESTAMP = new Date(1614265330 * 1000);
// Ed25519 seed of 32 bytes of 0x07.
const ASYMMETRIC_SECRET = "whsk_BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const ASYMMETRIC_PUBLIC = "whpk_6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    throw new Error(
      `Assertion failed: ${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`
    );
  }
}

function assertThrowsVerificationError(sw, fn, message) {
  try {
    fn();
  } catch (e) {
    assert(
      e instanceof sw.WebhookVerificationError,
      `${message}: expected WebhookVerificationError, got ${e}`
    );
    assert(e instanceof Error, `${message}: error is not an instance of Error`);
    return;
  }
  throw new Error(`Assertion failed: ${message}: did not throw`);
}

function headers(msgId, timestamp, signature) {
  return {
    "webhook-id": msgId,
    "webhook-timestamp": Math.floor(timestamp.getTime() / 1000).toString(),
    "webhook-signature": signature,
  };
}

/** Symmetric (`v1`, HMAC-SHA256) cases: these load only the library's pure JS dependencies. */
export const symmetricCases = {
  "exports are present": (sw) => {
    for (const name of [
      "Webhook",
      "WebhookAsymmetric",
      "WebhookAsymmetricSigner",
      "WebhookVerificationError",
    ]) {
      assertEqual(typeof sw[name], "function", `typeof ${name}`);
    }
  },

  "sign matches the known answer": (sw) => {
    const wh = new sw.Webhook(SECRET);
    assertEqual(
      wh.sign(MSG_ID, FIXED_TIMESTAMP, PAYLOAD),
      "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
      "signature"
    );
  },

  "verify a string payload": (sw) => {
    const wh = new sw.Webhook(SECRET);
    const now = new Date();
    const sig = wh.sign(MSG_ID, now, PAYLOAD);
    const parsed = wh.verify(PAYLOAD, headers(MSG_ID, now, sig));
    assertEqual(parsed.test, 2432232314, "parsed payload");
  },

  "verify a Uint8Array payload": (sw) => {
    const wh = new sw.Webhook(SECRET);
    const now = new Date();
    const bytes = new TextEncoder().encode(PAYLOAD);
    const sig = wh.sign(MSG_ID, now, bytes);
    const parsed = wh.verify(bytes, headers(MSG_ID, now, sig));
    assertEqual(parsed.test, 2432232314, "parsed payload");
  },

  "verify rejects a tampered payload": (sw) => {
    const wh = new sw.Webhook(SECRET);
    const now = new Date();
    const sig = wh.sign(MSG_ID, now, PAYLOAD);
    assertThrowsVerificationError(
      sw,
      () => wh.verify(`${PAYLOAD} `, headers(MSG_ID, now, sig)),
      "tampered payload"
    );
  },

  "verify rejects an old timestamp": (sw) => {
    const wh = new sw.Webhook(SECRET);
    const sig = wh.sign(MSG_ID, FIXED_TIMESTAMP, PAYLOAD);
    assertThrowsVerificationError(
      sw,
      () => wh.verify(PAYLOAD, headers(MSG_ID, FIXED_TIMESTAMP, sig)),
      "old timestamp"
    );
  },

  "endpoint verification challenge": (sw) => {
    const wh = new sw.Webhook(SECRET);
    const response = wh.endpointVerificationResponse("chal");
    assertEqual(response, "v1,HOPuqpukR63IGXbfYnZIMI4Y3nxVPwBZXDfwDjYZOtQ=", "response");
    wh.verifyEndpointVerificationResponse("chal", response);
  },
};

/** Asymmetric (`v2a`, ed25519) cases: these load `@stablelib/ed25519` (and its RNG). */
export const asymmetricCases = {
  "asymmetric sign and verify": (sw) => {
    const signer = new sw.WebhookAsymmetricSigner(ASYMMETRIC_SECRET);
    assertEqual(signer.publicKey(), ASYMMETRIC_PUBLIC, "public key");
    assertEqual(
      signer.sign("ep_1", "msg_1", FIXED_TIMESTAMP, "{}"),
      "v2a,PC1qWwAgHYhi5YvNwG/0YEsEGMa5swYecTXwh6s8nu4bC0DxVRWCcRvxkSxXVheZgm48tBLfemYsLJA8SWuMCA==",
      "signature"
    );

    const wh = new sw.WebhookAsymmetric("ep_1", [ASYMMETRIC_PUBLIC]);
    const now = new Date();
    const sig = signer.sign("ep_1", MSG_ID, now, PAYLOAD);
    const parsed = wh.verify(PAYLOAD, headers(MSG_ID, now, sig));
    assertEqual(parsed.test, 2432232314, "parsed payload");
    assertThrowsVerificationError(
      sw,
      () => wh.verify(`${PAYLOAD} `, headers(MSG_ID, now, sig)),
      "tampered payload"
    );
  },
};

export const cases = { ...symmetricCases, ...asymmetricCases };

/** Run `selected` against `sw`, log one line per case, and throw if any failed. */
export function runCases(sw, selected = cases, log = console.log) {
  const failures = [];
  for (const [name, fn] of Object.entries(selected)) {
    try {
      fn(sw);
      log(`ok - ${name}`);
    } catch (e) {
      failures.push(name);
      log(`not ok - ${name}: ${e && e.stack ? e.stack : e}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`${failures.length} case(s) failed: ${failures.join(", ")}`);
  }
}

// Asynchronous ML-DSA-65 cases. Each case returns a Promise. `mldsaCases` runs portable
// always and adds native cases where the runtime supports WebCrypto ML-DSA-65.

async function assertWebCryptoMlDsa() {
  try {
    const subtle = globalThis.crypto?.subtle;
    if (typeof subtle?.generateKey !== "function") return false;
    const keys = await subtle.generateKey({ name: "ML-DSA-65" }, true, [
      "sign",
      "verify",
    ]);
    const message = new Uint8Array([1, 2, 3]);
    const context = new TextEncoder().encode("standard-webhooks/v3h");
    const signature = await subtle.sign(
      { name: "ML-DSA-65", context },
      keys.privateKey,
      message
    );
    const base64 = {
      decode(value) {
        const binary = globalThis.atob(value);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
      },
    };
    const publicKey = await subtle.importKey(
      "raw-public",
      base64.decode(MLDSA_PRIMARY_PUBLIC.slice("whpqpk_".length)),
      { name: "ML-DSA-65" },
      true,
      ["verify"]
    );
    const privateKey = await subtle.importKey(
      "raw-seed",
      base64.decode(MLDSA_PRIMARY_SECRET.slice("whpqsk_".length)),
      { name: "ML-DSA-65" },
      true,
      ["sign"]
    );
    const derivedKey = await subtle.getPublicKey(privateKey, ["verify"]);
    await subtle.exportKey("raw-public", publicKey);
    await subtle.exportKey("raw-public", derivedKey);
    return await subtle.verify(
      { name: "ML-DSA-65", context },
      keys.publicKey,
      signature,
      message
    );
  } catch {
    return false;
  }
}

async function assertRejectsVerificationError(sw, fn, message) {
  try {
    await fn();
  } catch (e) {
    assert(
      e instanceof sw.WebhookVerificationError,
      `${message}: expected WebhookVerificationError, got ${e}`
    );
    assert(e instanceof Error, `${message}: error is not an instance of Error`);
    return;
  }
  throw new Error(`Assertion failed: ${message}: did not throw`);
}

export const mldsaPortableCases = {
  "ml-dsa exports are present": (sw) => {
    for (const name of ["WebhookMlDsa", "WebhookMlDsaSigner"]) {
      assertEqual(typeof sw[name], "function", `typeof ${name}`);
    }
    assertEqual(
      typeof new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET).sign,
      "function",
      "sign method"
    );
  },

  "ml-dsa known-answer vector verifies": async (sw) => {
    const v = MLDSA_JSON_VECTOR;
    const verifier = new sw.WebhookMlDsa(v.endpointId, [MLDSA_PRIMARY_PUBLIC], {
      provider: "portable",
    });
    const originalNow = Date.now;
    Date.now = () => v.timestamp * 1000;
    try {
      const parsed = await verifier.verify(v.payload, {
        "webhook-id": v.msgId,
        "webhook-timestamp": v.timestamp.toString(),
        "webhook-signature": `v3h,${v.signature}`,
      });
      assertEqual(parsed.test, 2432232314, "parsed payload");
    } finally {
      Date.now = originalNow;
    }
  },

  "ml-dsa portable sign and verify": async (sw) => {
    const signer = new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET, {
      provider: "portable",
    });
    assertEqual(await signer.publicKey(), MLDSA_PRIMARY_PUBLIC, "public key");
    const now = new Date();
    const signature = await signer.sign("ep_1", MSG_ID, now, PAYLOAD);
    assert(signature.startsWith("v3h,"), "signature prefix");
    const verifier = new sw.WebhookMlDsa("ep_1", [MLDSA_PRIMARY_PUBLIC], {
      provider: "portable",
    });
    const headers = {
      "webhook-id": MSG_ID,
      "webhook-timestamp": Math.floor(now.getTime() / 1000).toString(),
      "webhook-signature": signature,
    };
    const parsed = await verifier.verify(PAYLOAD, headers);
    assertEqual(parsed.test, 2432232314, "parsed payload");
    await assertRejectsVerificationError(
      sw,
      () => verifier.verify(`${PAYLOAD} `, headers),
      "tampered payload"
    );
  },

  "ml-dsa key rotation accepts any trusted key": async (sw) => {
    const primary = new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET, {
      provider: "portable",
    });
    const rotated = new sw.WebhookMlDsaSigner(MLDSA_ROTATED_SECRET, {
      provider: "portable",
    });
    const verifier = new sw.WebhookMlDsa(
      "ep_1",
      [MLDSA_ROTATED_PUBLIC, MLDSA_PRIMARY_PUBLIC],
      { provider: "portable" }
    );
    const now = new Date();
    for (const signer of [primary, rotated]) {
      const signature = await signer.sign("ep_1", MSG_ID, now, PAYLOAD);
      const parsed = await verifier.verify(PAYLOAD, {
        "webhook-id": MSG_ID,
        "webhook-timestamp": Math.floor(now.getTime() / 1000).toString(),
        "webhook-signature": signature,
      });
      assertEqual(parsed.test, 2432232314, "parsed payload");
    }
  },

  "ml-dsa portable works without WebCrypto": async (sw) => {
    // Keep the original crypto object; only hide subtle when the runtime allows it.
    const original = globalThis.crypto;
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    if (descriptor && descriptor.configurable) {
      Object.defineProperty(globalThis, "crypto", {
        value: { getRandomValues: original.getRandomValues.bind(original) },
        configurable: true,
        writable: true,
      });
    }
    try {
      const signer = new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET, {
        provider: "portable",
      });
      const now = new Date();
      const signature = await signer.sign("ep_1", MSG_ID, now, PAYLOAD);
      const verifier = new sw.WebhookMlDsa("ep_1", [MLDSA_PRIMARY_PUBLIC], {
        provider: "portable",
      });
      const parsed = await verifier.verify(PAYLOAD, {
        "webhook-id": MSG_ID,
        "webhook-timestamp": Math.floor(now.getTime() / 1000).toString(),
        "webhook-signature": signature,
      });
      assertEqual(parsed.test, 2432232314, "parsed payload");
    } finally {
      if (descriptor && descriptor.configurable) {
        Object.defineProperty(globalThis, "crypto", descriptor);
      }
    }
  },
};

export const mldsaNativeCases = {
  "ml-dsa native sign and verify": async (sw) => {
    if (!(await assertWebCryptoMlDsa())) {
      throw new Error("native ML-DSA-65 is not supported in this runtime");
    }
    const signer = new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET, {
      provider: "native",
    });
    assertEqual(await signer.publicKey(), MLDSA_PRIMARY_PUBLIC, "public key");
    const now = new Date();
    const signature = await signer.sign("ep_1", MSG_ID, now, PAYLOAD);
    const verifier = new sw.WebhookMlDsa("ep_1", [MLDSA_PRIMARY_PUBLIC], {
      provider: "native",
    });
    const parsed = await verifier.verify(PAYLOAD, {
      "webhook-id": MSG_ID,
      "webhook-timestamp": Math.floor(now.getTime() / 1000).toString(),
      "webhook-signature": signature,
    });
    assertEqual(parsed.test, 2432232314, "parsed payload");
  },

  "ml-dsa native verifies portable signature": async (sw) => {
    if (!(await assertWebCryptoMlDsa())) {
      throw new Error("native ML-DSA-65 is not supported in this runtime");
    }
    const signer = new sw.WebhookMlDsaSigner(MLDSA_PRIMARY_SECRET, {
      provider: "portable",
    });
    const now = new Date();
    const signature = await signer.sign("ep_1", MSG_ID, now, PAYLOAD);
    const verifier = new sw.WebhookMlDsa("ep_1", [MLDSA_PRIMARY_PUBLIC], {
      provider: "native",
    });
    const parsed = await verifier.verify(PAYLOAD, {
      "webhook-id": MSG_ID,
      "webhook-timestamp": Math.floor(now.getTime() / 1000).toString(),
      "webhook-signature": signature,
    });
    assertEqual(parsed.test, 2432232314, "parsed payload");
  },
};

/** All ML-DSA cases: portable always, native when supported. */
export const mldsaCases = {
  ...mldsaPortableCases,
  ...mldsaNativeCases,
};

/** The ML-DSA cases that apply to this runtime: portable always, native when supported. */
export async function mldsaCasesForRuntime() {
  const selected = { ...mldsaPortableCases };
  if (await assertWebCryptoMlDsa()) {
    Object.assign(selected, mldsaNativeCases);
  }
  return selected;
}

/** Run async cases against `sw`, log one line per case, and throw if any failed. */
export async function runAsyncCases(sw, selected = mldsaCases, log = console.log) {
  let entries = Object.entries(selected);
  if (selected === mldsaCases) {
    entries = Object.entries(await mldsaCasesForRuntime());
  } else if (selected === mldsaNativeCases) {
    entries = (await assertWebCryptoMlDsa()) ? entries : [];
  }
  const failures = [];
  for (const [name, fn] of entries) {
    try {
      await fn(sw);
      log(`ok - ${name}`);
    } catch (e) {
      failures.push(name);
      log(`not ok - ${name}: ${e && e.stack ? e.stack : e}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`${failures.length} case(s) failed: ${failures.join(", ")}`);
  }
}
