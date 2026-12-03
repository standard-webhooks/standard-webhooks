// The cases every ecosystem project runs against the packed library.
//
// This file takes the library as an argument rather than importing it, so each project imports
// `standardwebhooks` its own way (require, import, a bundler, Deno, ...) and then hands it in.
// It only uses globals that every runtime has (TextEncoder, Uint8Array, Date), no Node built-ins.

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
