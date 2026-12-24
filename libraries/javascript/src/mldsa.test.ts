import * as assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type TestContext, test } from "node:test";

import { WebhookMlDsa, WebhookMlDsaSigner, WebhookVerificationError } from "./index";

interface Vector {
  name: string;
  kind: "positive" | "negative";
  key: "primary" | "rotated";
  endpointId: string;
  msgId: string;
  timestamp: number;
  payload?: string;
  payloadBase64?: string;
  content?: string;
  contentBase64?: string;
  context: string;
  contextScope?: string;
  signature: string;
}

interface VectorFixture {
  provenance: string;
  context: string;
  keys: Record<"primary" | "rotated", { seed: string; publicKey: string }>;
  vectors: Vector[];
}

const fixture: VectorFixture = JSON.parse(
  readFileSync(join(__dirname, "..", "test", "mldsa-vectors.json"), "utf8")
);
const primaryKey = fixture.keys.primary;
const rotatedKey = fixture.keys.rotated;
const primarySecret = `whpqsk_${primaryKey.seed}`;
const primaryPublic = `whpqpk_${primaryKey.publicKey}`;
const rotatedSecret = `whpqsk_${rotatedKey.seed}`;
const rotatedPublic = `whpqpk_${rotatedKey.publicKey}`;
const defaultMsgID = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const defaultPayload = `{"test": 2432232314}`;
const toleranceInSeconds = 5 * 60;
const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function vector(name: string): Vector {
  const found = fixture.vectors.find((entry) => entry.name === name);
  assert.ok(found, `missing vector ${name}`);
  return found;
}

function encoded(data: Uint8Array): string {
  return Buffer.from(data).toString("base64");
}

function decoded(data: string): Uint8Array {
  return new Uint8Array(Buffer.from(data, "base64"));
}

function headers(
  msgId: string,
  timestamp: Date | number,
  signature: string
): Record<string, string> {
  const seconds =
    typeof timestamp === "number" ? timestamp : Math.floor(timestamp.getTime() / 1000);
  return {
    "webhook-id": msgId,
    "webhook-timestamp": seconds.toString(),
    "webhook-signature": signature,
  };
}

function vectorHeaders(v: Vector): Record<string, string> {
  return headers(v.msgId, v.timestamp, `v3h,${v.signature}`);
}

function vectorPayload(v: Vector): string | Uint8Array {
  if (v.payloadBase64 !== undefined) {
    return decoded(v.payloadBase64);
  }
  return v.payload ?? "";
}

/** Flips a low padding bit of a padded base64 string. */
function tweakBase64Padding(value: string): string {
  const index = value.length - 2;
  const previous = value[index] as string;
  const replacement = base64Alphabet[base64Alphabet.indexOf(previous) ^ 1] as string;
  return `${value.slice(0, index)}${replacement}${value.slice(index + 1)}`;
}

let nativeSupport: Promise<boolean> | undefined;

function nativeMlDsaSupported(): Promise<boolean> {
  if (nativeSupport === undefined) {
    nativeSupport = (async () => {
      try {
        const subtle = (globalThis.crypto?.subtle ?? {}) as Record<string, any>;
        if (typeof subtle.generateKey !== "function") {
          return false;
        }
        const keys = (await subtle.generateKey({ name: "ML-DSA-65" }, true, [
          "sign",
          "verify",
        ])) as CryptoKeyPair;
        const message = new Uint8Array([1, 2, 3]);
        const context = new TextEncoder().encode(fixture.context);
        const signature = await subtle.sign(
          { name: "ML-DSA-65", context },
          keys.privateKey,
          message
        );
        const publicKey = await subtle.importKey(
          "raw-public",
          decoded(primaryKey.publicKey),
          { name: "ML-DSA-65" },
          true,
          ["verify"]
        );
        const privateKey = await subtle.importKey(
          "raw-seed",
          decoded(primaryKey.seed),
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
    })();
  }
  return nativeSupport;
}

/** Portable always; native when the runtime passes the context support probe. */
async function providersForContext(): Promise<Array<"portable" | "native">> {
  return (await nativeMlDsaSupported()) ? ["portable", "native"] : ["portable"];
}

/** Native verifier with a warm support probe and a fresh WebCrypto verify spy. */
async function nativeVerifierSpy(t: TestContext) {
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], { provider: "native" });
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const spy = t.mock.method(globalThis.crypto.subtle, "verify");
  await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, signature));
  spy.mock.resetCalls();
  return { verifier, spy };
}

function runChild(body: string): void {
  const script = `
const lib = require(${JSON.stringify(join(__dirname, "..", "dist", "index.js"))});
const originalCrypto = globalThis.crypto;
${body}
(async () => {
  await run();
})().catch((e) => {
  console.error(e && e.stack ? e.stack : e);
  process.exit(1);
});
`;
  const result = spawnSync(process.execPath, ["-e", script], {
    cwd: join(__dirname, ".."),
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /ok/);
}

function runWithoutSubtle(body: string): void {
  runChild(`Object.defineProperty(globalThis, "crypto", {
  value: { getRandomValues: originalCrypto.getRandomValues.bind(originalCrypto) },
  configurable: true,
  writable: true,
});
async function run() {
${body}
}`);
}

function runWithContextRejectingSubtle(body: string): void {
  runChild(`const subtle = originalCrypto.subtle;
const proto = Object.getPrototypeOf(subtle);
const originalSign = proto.sign;
const originalVerify = proto.verify;
const defineMethod = (name, value) => {
  Object.defineProperty(proto, name, { value, configurable: true, writable: true });
};
// Some runtimes, such as Deno, implement ML-DSA-65 but reject a non-empty context.
defineMethod("sign", function (algorithm, key, data) {
  if (algorithm && algorithm.name === "ML-DSA-65" && algorithm.context && algorithm.context.byteLength > 0) {
    const error = new Error("non-empty ML-DSA context is not supported");
    error.name = "NotSupportedError";
    return Promise.reject(error);
  }
  return originalSign.call(this, algorithm, key, data);
});
defineMethod("verify", function (algorithm, key, signature, data) {
  if (algorithm && algorithm.name === "ML-DSA-65" && algorithm.context && algorithm.context.byteLength > 0) {
    const error = new Error("non-empty ML-DSA context is not supported");
    error.name = "NotSupportedError";
    return Promise.reject(error);
  }
  return originalVerify.call(this, algorithm, key, signature, data);
});
async function run() {
${body}
}`);
}

// Known-answer vectors generated with Go crypto/mldsa and checked with independent
// implementations in test/mldsa-ref.test.mjs.

test("ml-dsa signer derives the known public key", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  assert.equal(await signer.publicKey(), primaryPublic);
  const rotated = new WebhookMlDsaSigner(rotatedSecret, { provider: "portable" });
  assert.equal(await rotated.publicKey(), rotatedPublic);
});

test("ml-dsa verifier accepts the known-answer vectors", async (t) => {
  const names = [
    "json",
    "empty-payload",
    "utf8-payload",
    "rotated-key",
    "binary-payload",
  ];
  let clockEnabled = false;
  for (const name of names) {
    const v = vector(name);
    if (!clockEnabled) {
      t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
      clockEnabled = true;
    } else {
      t.mock.timers.setTime(v.timestamp * 1000);
    }
    const publicKey = `whpqpk_${fixture.keys[v.key].publicKey}`;
    const portable = new WebhookMlDsa(v.endpointId, [publicKey], {
      provider: "portable",
    });
    assert.equal(
      await portable.verify(vectorPayload(v), vectorHeaders(v), { jsonParse: false }),
      undefined,
      `${name} portable`
    );
    if (await nativeMlDsaSupported()) {
      const native = new WebhookMlDsa(v.endpointId, [publicKey], {
        provider: "native",
      });
      assert.equal(
        await native.verify(vectorPayload(v), vectorHeaders(v), { jsonParse: false }),
        undefined,
        `${name} native`
      );
    }
  }
});

test("ml-dsa native verifier parses a known JSON vector", async (t) => {
  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available");
    return;
  }
  const v = vector("json");
  t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
  const verifier = new WebhookMlDsa(v.endpointId, [primaryPublic], {
    provider: "native",
  });
  assert.deepEqual(await verifier.verify(v.payload as string, vectorHeaders(v)), {
    test: 2432232314,
  });
});

test("ml-dsa verifier parses a known JSON vector", async (t) => {
  const v = vector("json");
  t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
  const verifier = new WebhookMlDsa(v.endpointId, [primaryPublic]);
  assert.deepEqual(await verifier.verify(v.payload as string, vectorHeaders(v)), {
    test: 2432232314,
  });
  assert.equal(
    await verifier.verify(v.payload as string, vectorHeaders(v), { jsonParse: false }),
    undefined
  );
});

test("ml-dsa signer output has the v3h format and signs exact content", async (t) => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const payload = `{"test":"ünïcödé ✓"}`;
  const signature = await signer.sign("ep_utf8", defaultMsgID, timestamp, payload);
  assert.ok(signature.startsWith("v3h,"), signature.slice(0, 8));
  const body = signature.slice("v3h,".length);
  assert.equal(body.length, 4412);
  const raw = decoded(body);
  assert.equal(raw.length, 3309);
  assert.equal(encoded(raw), body);

  const verifier = new WebhookMlDsa("ep_utf8", [primaryPublic], {
    provider: "portable",
  });
  assert.deepEqual(
    await verifier.verify(payload, headers(defaultMsgID, timestamp, signature)),
    JSON.parse(payload)
  );

  // A signature for ep_utf8 must not verify for another endpoint.
  const wrongVerifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  await assert.rejects(
    wrongVerifier.verify(payload, headers(defaultMsgID, timestamp, signature)),
    WebhookVerificationError
  );

  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available for independent verification");
    return;
  }
  const publicKey = await (globalThis.crypto.subtle.importKey as any)(
    "raw-public",
    decoded(primaryKey.publicKey),
    { name: "ML-DSA-65" },
    false,
    ["verify"]
  );
  const content = new TextEncoder().encode(
    `ep_utf8.${defaultMsgID}.${Math.floor(timestamp.getTime() / 1000)}.${payload}`
  );
  const context = new TextEncoder().encode(fixture.context);
  assert.equal(
    await (globalThis.crypto.subtle.verify as any)(
      { name: "ML-DSA-65", context },
      publicKey,
      raw,
      content
    ),
    true
  );
  const wrongContent = new TextEncoder().encode(
    `ep_utf8.${defaultMsgID}.${Math.floor(timestamp.getTime() / 1000)}.${payload} `
  );
  assert.equal(
    await (globalThis.crypto.subtle.verify as any)(
      { name: "ML-DSA-65", context },
      publicKey,
      raw,
      wrongContent
    ),
    false
  );
  assert.equal(
    await (globalThis.crypto.subtle.verify as any)(
      { name: "ML-DSA-65", context: new Uint8Array() },
      publicKey,
      raw,
      content
    ),
    false
  );
});

test("ml-dsa signs and verifies binary payloads and subarrays byte for byte", async (t) => {
  const v = vector("binary-payload");
  const rawPayload = decoded(v.payloadBase64 as string);
  const padded = new Uint8Array(rawPayload.length + 4);
  padded.set(rawPayload, 2);
  const view = padded.subarray(2, 2 + rawPayload.length);

  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign(v.endpointId, v.msgId, timestamp, view);
  assert.ok(signature.startsWith("v3h,"));
  assert.equal(decoded(signature.slice("v3h,".length)).length, 3309);

  const verifier = new WebhookMlDsa(v.endpointId, [primaryPublic], {
    provider: "portable",
  });
  const messageHeaders = headers(v.msgId, timestamp, signature);
  assert.equal(
    await verifier.verify(view, messageHeaders, { jsonParse: false }),
    undefined
  );
  assert.equal(
    await verifier.verify(Buffer.from(rawPayload), messageHeaders, { jsonParse: false }),
    undefined
  );
  await assert.rejects(
    verifier.verify(padded, messageHeaders, { jsonParse: false }),
    WebhookVerificationError
  );

  // The independent vector signs the same payload bytes with the same key.
  t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
  assert.equal(
    await verifier.verify(rawPayload, vectorHeaders(v), { jsonParse: false }),
    undefined
  );
});

test("ml-dsa rejects signatures made with another context", async (t) => {
  const names = ["wrong-context-empty", "wrong-context-case"];
  let clockEnabled = false;
  for (const name of names) {
    const v = vector(name);
    if (!clockEnabled) {
      t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
      clockEnabled = true;
    } else {
      t.mock.timers.setTime(v.timestamp * 1000);
    }
    for (const provider of await providersForContext()) {
      const verifier = new WebhookMlDsa(v.endpointId, [primaryPublic], { provider });
      await assert.rejects(
        verifier.verify(v.payload as string, vectorHeaders(v)),
        WebhookVerificationError,
        `${name} ${provider}`
      );
    }
  }
});

test("ml-dsa rejects prehash and missing endpoint prefix signatures", async (t) => {
  const names = ["prehash", "missing-endpoint-prefix"];
  let clockEnabled = false;
  for (const name of names) {
    const v = vector(name);
    if (!clockEnabled) {
      t.mock.timers.enable({ apis: ["Date"], now: v.timestamp * 1000 });
      clockEnabled = true;
    } else {
      t.mock.timers.setTime(v.timestamp * 1000);
    }
    for (const provider of await providersForContext()) {
      const verifier = new WebhookMlDsa(v.endpointId, [primaryPublic], { provider });
      await assert.rejects(
        verifier.verify(v.payload as string, vectorHeaders(v)),
        WebhookVerificationError,
        `${name} ${provider}`
      );
    }
  }
});

test("ml-dsa rejects invalid provider options", () => {
  assert.throws(
    () => new WebhookMlDsa("ep_1", [primaryPublic], { provider: "other" as any }),
    Error
  );
  assert.throws(
    () => new WebhookMlDsaSigner(primarySecret, { provider: "other" as any }),
    Error
  );
});

test("ml-dsa verifier rejects malformed public keys", () => {
  assert.throws(() => new WebhookMlDsa("ep_1", []), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", undefined as any), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", [123 as any]), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", [primaryKey.publicKey]), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", [`whpk_${primaryKey.publicKey}`]), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", [`whsec_${primaryKey.publicKey}`]), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", ["whpqpk_"]), Error);
  assert.throws(() => new WebhookMlDsa("ep_1", ["whpqpk_!!!"]), Error);
  for (const length of [0, 31, 1951, 1953]) {
    assert.throws(
      () => new WebhookMlDsa("ep_1", [`whpqpk_${encoded(new Uint8Array(length))}`]),
      Error,
      `length ${length}`
    );
  }
  assert.throws(
    () =>
      new WebhookMlDsa("ep_1", [`whpqpk_${tweakBase64Padding(primaryKey.publicKey)}`]),
    Error
  );
  assert.throws(() => new WebhookMlDsa("", [primaryPublic]), Error);
  assert.throws(() => new WebhookMlDsa("ep.1", [primaryPublic]), Error);
  assert.ok(new WebhookMlDsa("ep_1", [`\t${primaryPublic}\n`]));
});

test("ml-dsa signer rejects malformed secret keys", () => {
  assert.throws(() => new WebhookMlDsaSigner(undefined as any), Error);
  assert.throws(() => new WebhookMlDsaSigner(123 as any), Error);
  assert.throws(() => new WebhookMlDsaSigner(primaryKey.seed), Error);
  assert.throws(() => new WebhookMlDsaSigner(primaryPublic), Error);
  assert.throws(
    () => new WebhookMlDsaSigner(primarySecret.replace("whpqsk_", "whsk_")),
    Error
  );
  assert.throws(() => new WebhookMlDsaSigner("whpqsk_"), Error);
  assert.throws(() => new WebhookMlDsaSigner("whpqsk_!!!"), Error);
  for (const length of [0, 31, 33, 64]) {
    assert.throws(
      () => new WebhookMlDsaSigner(`whpqsk_${encoded(new Uint8Array(length))}`),
      Error,
      `length ${length}`
    );
  }
  assert.throws(
    () => new WebhookMlDsaSigner(`whpqsk_${tweakBase64Padding(primaryKey.seed)}`),
    Error
  );
  assert.ok(new WebhookMlDsaSigner(`\t${primarySecret}\n`));
});

test("ml-dsa signer rejects invalid endpoint ids and payload types", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  for (const endpointId of ["", "ep.1"]) {
    await assert.rejects(
      signer.sign(endpointId, defaultMsgID, new Date(), defaultPayload),
      Error
    );
  }
  for (const payload of [
    { test: 1 },
    Uint16Array.from([1, 2]),
    new DataView(new ArrayBuffer(2)),
  ]) {
    await assert.rejects(
      signer.sign("ep_1", defaultMsgID, new Date(), payload as any),
      Error
    );
  }
});

test("ml-dsa rejects malformed signature encodings and lengths", async () => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const validSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const validBody = validSignature.slice("v3h,".length);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  const badTokens = [
    "v3h",
    "v3h,",
    "v3h,!!!!",
    `v3h,${encoded(new Uint8Array(0))}`,
    `v3h,${encoded(new Uint8Array(64))}`,
    `v3h,${encoded(new Uint8Array(3308))}`,
    `v3h,${encoded(new Uint8Array(3310))}`,
    `v3h,${validBody.slice(0, -1)}`,
    `v3h,${validBody}A`,
    `v3h,!${validBody.slice(1)}`,
    `v3h,${validBody}=`,
    `v3h,${validBody.slice(0, -2)}==`,
  ];
  for (const token of badTokens) {
    await assert.rejects(
      verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, token)),
      WebhookVerificationError,
      token.slice(0, 12)
    );
  }
});

test("ml-dsa rejects wrong signature lengths before provider verification", async (t) => {
  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available");
    return;
  }
  const { verifier, spy } = await nativeVerifierSpy(t);
  const timestamp = new Date();
  for (const length of [0, 64, 3308, 3310]) {
    await assert.rejects(
      verifier.verify(
        defaultPayload,
        headers(defaultMsgID, timestamp, `v3h,${encoded(new Uint8Array(length))}`)
      ),
      WebhookVerificationError
    );
  }
  assert.equal(spy.mock.callCount(), 0);
});

test("ml-dsa rejects a signature with more than 32 tokens before verification", async (t) => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const validSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  const acceptedHeader = [validSignature, ...Array(31).fill("v1,AAAA")].join(" ");
  assert.deepEqual(
    await verifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, acceptedHeader)
    ),
    JSON.parse(defaultPayload)
  );
  const rejectedHeader = [validSignature, ...Array(32).fill("v1,AAAA")].join(" ");
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, rejectedHeader)),
    WebhookVerificationError
  );

  if (await nativeMlDsaSupported()) {
    const { verifier: native, spy } = await nativeVerifierSpy(t);
    await assert.rejects(
      native.verify(defaultPayload, headers(defaultMsgID, timestamp, rejectedHeader)),
      WebhookVerificationError
    );
    assert.equal(spy.mock.callCount(), 0);
  }
});

test("ml-dsa rejects signature headers larger than 32768 bytes", async (t) => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const validSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  const fillerLength = 32768 - validSignature.length - 1;
  const atLimit = `${validSignature} v1,${"A".repeat(fillerLength - 3)}`;
  assert.equal(atLimit.length, 32768);
  assert.deepEqual(
    await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, atLimit)),
    JSON.parse(defaultPayload)
  );
  const overLimit = `${atLimit}A`;
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, overLimit)),
    WebhookVerificationError
  );

  // A valid token comes first, so a character-count limit would accept this header.
  const multibyte = `v1,${"é".repeat(15000)}`;
  const header = `${validSignature} ${multibyte}`;
  assert.ok(header.length < 32768);
  assert.ok(Buffer.byteLength(header, "utf8") > 32768);
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, header)),
    WebhookVerificationError
  );

  if (await nativeMlDsaSupported()) {
    const { verifier: native, spy } = await nativeVerifierSpy(t);
    await assert.rejects(
      native.verify(defaultPayload, headers(defaultMsgID, timestamp, overLimit)),
      WebhookVerificationError
    );
    await assert.rejects(
      native.verify(defaultPayload, headers(defaultMsgID, timestamp, header)),
      WebhookVerificationError
    );
    assert.equal(spy.mock.callCount(), 0);
  }
});

test("ml-dsa considers at most 8 ML-DSA tokens", async (t) => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const validSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const short = "v3h,AAAA";
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  const eighth = [short, short, short, short, short, short, short, validSignature].join(
    " "
  );
  assert.deepEqual(
    await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, eighth)),
    JSON.parse(defaultPayload)
  );
  const ninth = [
    short,
    short,
    short,
    short,
    short,
    short,
    short,
    short,
    validSignature,
  ].join(" ");
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, ninth)),
    WebhookVerificationError
  );

  // Eight full-size tokens do not fit in the header limit. Seven do, and the provider
  // receives one call per full-size token.
  if (await nativeMlDsaSupported()) {
    const full = `v3h,${"A".repeat(4412)}`;
    const { verifier: native, spy } = await nativeVerifierSpy(t);
    const sevenFull = Array(7).fill(full).join(" ");
    const header = `${sevenFull} ${short} ${short}`;
    assert.ok(header.length < 32768);
    await assert.rejects(
      native.verify(defaultPayload, headers(defaultMsgID, timestamp, header)),
      WebhookVerificationError
    );
    assert.equal(spy.mock.callCount(), 7);
  }
});

test("ml-dsa checks base64 lengths at the 4412 character boundary", async () => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const body = signature.slice("v3h,".length);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  assert.equal(body.length, 4412);
  await assert.rejects(
    verifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, `v3h,${body.slice(0, 4411)}`)
    ),
    WebhookVerificationError
  );
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, `v3h,${body}A`)),
    WebhookVerificationError
  );
  assert.deepEqual(
    await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, signature)),
    JSON.parse(defaultPayload)
  );
});

test("ml-dsa rejects untrusted keys, changed inputs, and other signature versions", async () => {
  const timestamp = new Date();
  const primary = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const rotated = new WebhookMlDsaSigner(rotatedSecret, { provider: "portable" });
  const signature = await primary.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const valid = headers(defaultMsgID, timestamp, signature);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });

  const rotatedSignature = await rotated.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, rotatedSignature)),
    WebhookVerificationError
  );

  const wrongEndpoint = await primary.sign(
    "ep_2",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, wrongEndpoint)),
    WebhookVerificationError
  );

  await assert.rejects(
    verifier.verify(`${defaultPayload} `, valid),
    WebhookVerificationError
  );
  await assert.rejects(
    verifier.verify(defaultPayload, { ...valid, "webhook-id": "msg_other" }),
    WebhookVerificationError
  );
  const later = Math.floor(timestamp.getTime() / 1000) + 1;
  await assert.rejects(
    verifier.verify(defaultPayload, { ...valid, "webhook-timestamp": later.toString() }),
    WebhookVerificationError
  );

  for (const prefix of ["v1", "v2a", "v3x"]) {
    await assert.rejects(
      verifier.verify(
        defaultPayload,
        headers(defaultMsgID, timestamp, signature.replace("v3h,", `${prefix},`))
      ),
      WebhookVerificationError
    );
  }

  const upper: Record<string, string> = {};
  for (const [key, value] of Object.entries(valid)) {
    upper[key.toUpperCase()] = value;
  }
  assert.deepEqual(
    await verifier.verify(defaultPayload, upper),
    JSON.parse(defaultPayload)
  );
  assert.deepEqual(
    await verifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, `v1,abc v2a,abc ${signature}`)
    ),
    JSON.parse(defaultPayload)
  );

  for (const header of ["webhook-id", "webhook-timestamp", "webhook-signature"]) {
    const missing = { ...valid };
    delete missing[header];
    await assert.rejects(
      verifier.verify(defaultPayload, missing),
      new WebhookVerificationError("Missing required headers"),
      header
    );
  }
});

test("ml-dsa rejects old and future timestamps before crypto", async (t) => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const now = Math.floor(Date.now() / 1000);
  const oldTimestamp = new Date((now - toleranceInSeconds - 5) * 1000);
  const futureTimestamp = new Date((now + toleranceInSeconds + 5) * 1000);
  const oldSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    oldTimestamp,
    defaultPayload
  );
  const futureSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    futureTimestamp,
    defaultPayload
  );
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], { provider: "auto" });
  // Warm the auto provider so its support probe is complete before the spy starts.
  const current = new Date();
  const currentSignature = await signer.sign(
    "ep_1",
    defaultMsgID,
    current,
    defaultPayload
  );
  await verifier.verify(defaultPayload, headers(defaultMsgID, current, currentSignature));

  const spy = t.mock.method(globalThis.crypto.subtle, "verify");
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, oldTimestamp, oldSignature)),
    new WebhookVerificationError("Message timestamp too old")
  );
  await assert.rejects(
    verifier.verify(
      defaultPayload,
      headers(defaultMsgID, futureTimestamp, futureSignature)
    ),
    new WebhookVerificationError("Message timestamp too new")
  );
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, oldTimestamp, "v3h,AAAA")),
    new WebhookVerificationError("Message timestamp too old")
  );
  await assert.rejects(
    verifier.verify(defaultPayload, headers(defaultMsgID, futureTimestamp, "v3h,AAAA")),
    new WebhookVerificationError("Message timestamp too new")
  );
  assert.equal(spy.mock.callCount(), 0);
});

test("ml-dsa rejects non-canonical timestamp headers", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const base = headers(defaultMsgID, timestamp, signature);
  const value = base["webhook-timestamp"] as string;
  for (const malformed of [
    `${value}abc`,
    `${value} `,
    ` ${value}`,
    `${value}.5`,
    `+${value}`,
    `-${value}`,
    `0${value}`,
  ]) {
    await assert.rejects(
      verifier.verify(defaultPayload, { ...base, "webhook-timestamp": malformed }),
      WebhookVerificationError,
      JSON.stringify(malformed)
    );
  }
});

test("ml-dsa verify accepts a repeated webhook-id; replay protection is external", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const messageHeaders = headers(defaultMsgID, timestamp, signature);
  assert.deepEqual(await verifier.verify(defaultPayload, messageHeaders), {
    test: 2432232314,
  });
  assert.deepEqual(await verifier.verify(defaultPayload, messageHeaders), {
    test: 2432232314,
  });
});

test("ml-dsa verify accepts a signature from any rotated key", async () => {
  const timestamp = new Date();
  const primary = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const rotated = new WebhookMlDsaSigner(rotatedSecret, { provider: "portable" });
  const verifier = new WebhookMlDsa("ep_1", [rotatedPublic, primaryPublic], {
    provider: "portable",
  });
  const primarySignature = await primary.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const rotatedSignature = await rotated.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  assert.deepEqual(
    await verifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, primarySignature)
    ),
    JSON.parse(defaultPayload)
  );
  assert.deepEqual(
    await verifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, rotatedSignature)
    ),
    JSON.parse(defaultPayload)
  );
  const primaryOnly = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  await assert.rejects(
    primaryOnly.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, rotatedSignature)
    ),
    WebhookVerificationError
  );
});

test("ml-dsa auto selects native WebCrypto when supported", async (t) => {
  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available");
    return;
  }
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], { provider: "auto" });
  const validHeaders = headers(defaultMsgID, timestamp, signature);
  // Warm the support probe before counting verify calls.
  assert.deepEqual(await verifier.verify(defaultPayload, validHeaders), {
    test: 2432232314,
  });
  const spy = t.mock.method(globalThis.crypto.subtle, "verify");
  assert.deepEqual(await verifier.verify(defaultPayload, validHeaders), {
    test: 2432232314,
  });
  assert.ok(spy.mock.callCount() > 0, "auto provider must call WebCrypto verify");
  const call = spy.mock.calls[0];
  assert.equal((call.arguments[0] as { name: string }).name, "ML-DSA-65");
});

test("ml-dsa portable never invokes WebCrypto sign or verify", async (t) => {
  const signSpy = t.mock.method(globalThis.crypto.subtle, "sign");
  const verifySpy = t.mock.method(globalThis.crypto.subtle, "verify");
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const publicKey = await signer.publicKey();
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const verifier = new WebhookMlDsa("ep_1", [publicKey], { provider: "portable" });
  assert.deepEqual(
    await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, signature)),
    JSON.parse(defaultPayload)
  );
  assert.equal(signSpy.mock.callCount(), 0);
  assert.equal(verifySpy.mock.callCount(), 0);
});

test("ml-dsa auto signer uses native WebCrypto when supported", async (t) => {
  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available");
    return;
  }
  const timestamp = new Date();
  const warmSigner = new WebhookMlDsaSigner(primarySecret, { provider: "auto" });
  assert.equal(await warmSigner.publicKey(), primaryPublic);

  const defaultSigner = new WebhookMlDsaSigner(primarySecret);
  const autoSigner = new WebhookMlDsaSigner(primarySecret, { provider: "auto" });
  const getPublicKeySpy = t.mock.method(globalThis.crypto.subtle as any, "getPublicKey");
  assert.equal(await defaultSigner.publicKey(), primaryPublic);
  assert.equal(await autoSigner.publicKey(), primaryPublic);
  assert.ok(getPublicKeySpy.mock.callCount() > 0, "auto signer must call WebCrypto");
  getPublicKeySpy.mock.resetCalls();
  assert.equal(await defaultSigner.publicKey(), primaryPublic);
  assert.equal(getPublicKeySpy.mock.callCount(), 0, "native public key is cached");

  const signSpy = t.mock.method(globalThis.crypto.subtle, "sign");
  const signature = await defaultSigner.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  assert.ok(signSpy.mock.callCount() > 0, "auto signer must call WebCrypto sign");
  assert.equal(
    (signSpy.mock.calls[0].arguments[0] as { name: string }).name,
    "ML-DSA-65"
  );
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], { provider: "portable" });
  assert.deepEqual(
    await verifier.verify(defaultPayload, headers(defaultMsgID, timestamp, signature)),
    JSON.parse(defaultPayload)
  );
});

test("ml-dsa auto falls back to portable when native rejects a non-empty context", () => {
  runWithContextRejectingSubtle(`
  const secret = ${JSON.stringify(primarySecret)};
  const publicKeyValue = ${JSON.stringify(primaryPublic)};
  const payload = ${JSON.stringify(defaultPayload)};
  const signer = new lib.WebhookMlDsaSigner(secret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", "msg_1", timestamp, payload);
  const messageHeaders = {
    "webhook-id": "msg_1",
    "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
    "webhook-signature": signature,
  };
  const autoVerifier = new lib.WebhookMlDsa("ep_1", [publicKeyValue], { provider: "auto" });
  const parsed = await autoVerifier.verify(payload, messageHeaders);
  if (parsed.test !== 2432232314) throw new Error("auto fallback verify failed");
  const autoSigner = new lib.WebhookMlDsaSigner(secret, { provider: "auto" });
  if (await autoSigner.publicKey() !== publicKeyValue) throw new Error("auto fallback public key failed");
  const autoSignature = await autoSigner.sign("ep_1", "msg_2", timestamp, payload);
  const autoHeaders = {
    "webhook-id": "msg_2",
    "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
    "webhook-signature": autoSignature,
  };
  const portableVerifier = new lib.WebhookMlDsa("ep_1", [publicKeyValue], { provider: "portable" });
  if ((await portableVerifier.verify(payload, autoHeaders)).test !== 2432232314) {
    throw new Error("auto fallback signer output failed");
  }
  let nativeRejected = false;
  try {
    const nativeVerifier = new lib.WebhookMlDsa("ep_1", [publicKeyValue], { provider: "native" });
    await nativeVerifier.verify(payload, messageHeaders);
  } catch {
    nativeRejected = true;
  }
  if (!nativeRejected) throw new Error("native verifier accepted unsupported context");
  let nativeSignerRejected = false;
  try {
    const nativeSigner = new lib.WebhookMlDsaSigner(secret, { provider: "native" });
    await nativeSigner.sign("ep_1", "msg_2", timestamp, payload);
  } catch {
    nativeSignerRejected = true;
  }
  if (!nativeSignerRejected) {
    throw new Error("native signer accepted unsupported context");
  }
  console.log("ok");
`);
});

test("ml-dsa portable works without WebCrypto support", () => {
  runWithoutSubtle(`
  const secret = ${JSON.stringify(primarySecret)};
  const publicKeyValue = ${JSON.stringify(primaryPublic)};
  const signer = new lib.WebhookMlDsaSigner(secret, { provider: "portable" });
  const publicKey = await signer.publicKey();
  if (publicKey !== publicKeyValue) throw new Error("public key mismatch");
  const timestamp = new Date();
  const payload = ${JSON.stringify(defaultPayload)};
  const signature = await signer.sign("ep_1", "msg_1", timestamp, payload);
  const messageHeaders = {
    "webhook-id": "msg_1",
    "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
    "webhook-signature": signature,
  };
  const portable = new lib.WebhookMlDsa("ep_1", [publicKey], { provider: "portable" });
  if (await portable.verify(payload, messageHeaders, { jsonParse: false }) !== undefined) {
    throw new Error("jsonParse false");
  }
  const auto = new lib.WebhookMlDsa("ep_1", [publicKey], { provider: "auto" });
  const parsed = await auto.verify(payload, messageHeaders);
  if (parsed.test !== 2432232314) throw new Error("auto fallback failed");
  const autoSigner = new lib.WebhookMlDsaSigner(secret, { provider: "auto" });
  if (await autoSigner.publicKey() !== publicKeyValue) {
    throw new Error("auto fallback public key failed");
  }
  const autoSignature = await autoSigner.sign("ep_1", "msg_auto", timestamp, payload);
  const autoHeaders = {
    "webhook-id": "msg_auto",
    "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
    "webhook-signature": autoSignature,
  };
  if ((await portable.verify(payload, autoHeaders)).test !== 2432232314) {
    throw new Error("auto fallback signer failed");
  }
  console.log("ok");
`);
});

test("ml-dsa native rejects an unsupported runtime", () => {
  runWithoutSubtle(`
  const secret = ${JSON.stringify(primarySecret)};
  const publicKeyValue = ${JSON.stringify(primaryPublic)};
  const payload = ${JSON.stringify(defaultPayload)};
  const portableSigner = new lib.WebhookMlDsaSigner(secret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await portableSigner.sign("ep_1", "msg_1", timestamp, payload);
  const messageHeaders = {
    "webhook-id": "msg_1",
    "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
    "webhook-signature": signature,
  };
  let verifierRejected = false;
  try {
    const verifier = new lib.WebhookMlDsa("ep_1", [publicKeyValue], { provider: "native" });
    await verifier.verify(payload, messageHeaders);
  } catch {
    verifierRejected = true;
  }
  if (!verifierRejected) {
    throw new Error("native verifier did not reject the unsupported runtime");
  }
  let signerRejected = false;
  try {
    const signer = new lib.WebhookMlDsaSigner(secret, { provider: "native" });
    await signer.sign("ep_1", "msg_1", timestamp, payload);
  } catch {
    signerRejected = true;
  }
  if (!signerRejected) {
    throw new Error("native signer did not reject the unsupported runtime");
  }
  console.log("ok");
`);
});

test("ml-dsa native and portable providers cross-verify", async (t) => {
  if (!(await nativeMlDsaSupported())) {
    t.skip("native ML-DSA-65 is not available");
    return;
  }
  const timestamp = new Date();
  const portableSigner = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const nativeSigner = new WebhookMlDsaSigner(primarySecret, { provider: "native" });
  assert.equal(await nativeSigner.publicKey(), await portableSigner.publicKey());

  const portableSignature = await portableSigner.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const nativeSignature = await nativeSigner.sign(
    "ep_1",
    defaultMsgID,
    timestamp,
    defaultPayload
  );
  const portableVerifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const nativeVerifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "native",
  });

  assert.deepEqual(
    await nativeVerifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, portableSignature)
    ),
    JSON.parse(defaultPayload)
  );
  assert.deepEqual(
    await portableVerifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, nativeSignature)
    ),
    JSON.parse(defaultPayload)
  );
});

test("ml-dsa provider rejection becomes WebhookVerificationError", async (t) => {
  const timestamp = new Date();
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);

  const portableVerifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const zeroSignature = `v3h,${encoded(new Uint8Array(3309))}`;
  await assert.rejects(
    portableVerifier.verify(
      defaultPayload,
      headers(defaultMsgID, timestamp, zeroSignature)
    ),
    WebhookVerificationError
  );

  if (!(await nativeMlDsaSupported())) {
    return;
  }
  const nativeVerifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "native",
  });
  const validHeaders = headers(defaultMsgID, timestamp, signature);
  assert.deepEqual(await nativeVerifier.verify(defaultPayload, validHeaders), {
    test: 2432232314,
  });
  const spy = t.mock.method(globalThis.crypto.subtle, "verify", async () => {
    throw new Error("provider exploded");
  });
  await assert.rejects(
    nativeVerifier.verify(defaultPayload, validHeaders),
    WebhookVerificationError
  );
  assert.ok(spy.mock.callCount() > 0);
});

test("ml-dsa verify matches JSON parsing behavior", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const signAndVerify = async (
    payload: string | Uint8Array,
    options?: { jsonParse?: boolean }
  ) => {
    const signature = await signer.sign("ep_1", defaultMsgID, timestamp, payload);
    return await verifier.verify(
      payload,
      headers(defaultMsgID, timestamp, signature),
      options
    );
  };

  assert.deepEqual(await signAndVerify(defaultPayload), { test: 2432232314 });
  assert.equal(await signAndVerify(defaultPayload, { jsonParse: false }), undefined);
  assert.equal(await signAndVerify(""), undefined);
  assert.equal(await signAndVerify("", { jsonParse: false }), undefined);
  assert.equal(await signAndVerify(new Uint8Array()), undefined);
  assert.deepEqual(await signAndVerify(new TextEncoder().encode(defaultPayload)), {
    test: 2432232314,
  });
  assert.equal(
    await signAndVerify(Uint8Array.from([0xff, 0xfe, 0x00]), { jsonParse: false }),
    undefined
  );
  await assert.rejects(signAndVerify(Uint8Array.from([0xff, 0xfe, 0x00])), SyntaxError);
  const jsonBytes = new TextEncoder().encode(defaultPayload);
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...jsonBytes]);
  assert.deepEqual(await signAndVerify(bom), { test: 2432232314 });
});

test("ml-dsa verify rejects invalid payload types", async () => {
  const signer = new WebhookMlDsaSigner(primarySecret, { provider: "portable" });
  const timestamp = new Date();
  const signature = await signer.sign("ep_1", defaultMsgID, timestamp, defaultPayload);
  const verifier = new WebhookMlDsa("ep_1", [primaryPublic], {
    provider: "portable",
  });
  const messageHeaders = headers(defaultMsgID, timestamp, signature);
  for (const payload of [
    { test: 1 },
    Uint16Array.from([1, 2]),
    new DataView(new ArrayBuffer(2)),
  ]) {
    await assert.rejects(verifier.verify(payload as any, messageHeaders), Error);
  }
});

test("spec documents the ML-DSA-65 encoding, limits, and experimental status", () => {
  const spec = readFileSync(
    join(__dirname, "..", "..", "..", "spec", "standard-webhooks.md"),
    "utf8"
  );
  assert.match(spec, /ML-DSA-65/);
  assert.match(spec, /experimental/i);
  assert.match(spec, /pure ML-DSA/i);
  assert.match(spec, /v3h,/);
  assert.match(spec, /whpqpk_/);
  assert.match(spec, /whpqsk_/);
  assert.ok(spec.includes(fixture.context), "context string");
  assert.match(spec, /32,?768/);
  assert.match(spec, /4,?412/);
  assert.match(spec, /at most (?:8|eight)|up to (?:8|eight)/i);

  // The documented known-answer vector must match the fixture.
  const v = vector("json");
  for (const field of [
    `v3h,${v.signature}`,
    primaryPublic,
    primarySecret,
    v.endpointId,
    v.msgId,
    v.timestamp.toString(),
    v.payload as string,
  ]) {
    assert.ok(spec.includes(field), `spec is missing ${field.slice(0, 40)}`);
  }

  // Any v3h signature in the spec must decode to a valid signature length.
  for (const match of spec.matchAll(/v3h,([A-Za-z0-9+/]+=*)/g)) {
    assert.equal(match[1].length, 4412, "signature base64 length");
    assert.equal(decoded(match[1]).length, 3309, "signature byte length");
  }
});

test("README documents experimental ML-DSA status, providers, and replay protection", () => {
  const readme = readFileSync(join(__dirname, "..", "README.md"), "utf8");
  assert.match(readme, /WebhookMlDsa/);
  assert.match(readme, /experimental/i);
  assert.match(readme, /provider/i);
  assert.match(readme, /webhook-id/);
  assert.match(readme, /replay/i);
});
