// Independent checks of test/mldsa-vectors.json against Node.js WebCrypto ML-DSA-65.
// The vectors come from Go crypto/mldsa. This test also checks the fixture against another
// implementation present on Node versions that implement the ML-DSA-65 WebCrypto API.
import * as assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const fixture = JSON.parse(
  readFileSync(new URL("./mldsa-vectors.json", import.meta.url), "utf8")
);

const SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

function webCryptoMlDsa() {
  const subtle = globalThis.crypto?.subtle;
  return typeof subtle?.importKey === "function" && typeof subtle?.verify === "function";
}

for (const vector of fixture.vectors) {
  test(`native ML-DSA-65 agrees with the reference vector: ${vector.name}`, async (t) => {
    if (!webCryptoMlDsa()) {
      t.skip("Node.js WebCrypto ML-DSA-65 is not available");
      return;
    }
    const key = fixture.keys[vector.key];
    const publicKey = Buffer.from(key.publicKey, "base64");
    const signature = Buffer.from(vector.signature, "base64");
    const content = vector.contentBase64
      ? Buffer.from(vector.contentBase64, "base64")
      : Buffer.from(vector.content, "utf8");
    const context = Buffer.from(vector.context, "utf8");
    const subtle = globalThis.crypto.subtle;
    let imported;
    let importedRaw;
    try {
      imported = await subtle.importKey(
        "spki",
        Buffer.concat([SPKI_PREFIX, publicKey]),
        { name: "ML-DSA-65" },
        false,
        ["verify"]
      );
      importedRaw = await subtle.importKey(
        "raw-public",
        publicKey,
        { name: "ML-DSA-65" },
        false,
        ["verify"]
      );
    } catch {
      t.skip("this runtime does not import the ML-DSA-65 WebCrypto key format");
      return;
    }
    const ownContent =
      vector.signedContentBase64 !== undefined
        ? Buffer.from(vector.signedContentBase64, "base64")
        : vector.signedContent !== undefined
          ? Buffer.from(vector.signedContent, "utf8")
          : content;
    const ownContext = Buffer.from(vector.signedContext ?? vector.context, "utf8");
    if (vector.kind === "positive") {
      assert.equal(
        await subtle.verify({ name: "ML-DSA-65", context }, imported, signature, content),
        true,
        "positive vector verifies"
      );
      assert.equal(
        await subtle.verify(
          { name: "ML-DSA-65", context: Buffer.from(fixture.context) },
          importedRaw,
          signature,
          content
        ),
        true,
        "raw-public import verifies"
      );
    } else {
      assert.equal(
        await subtle.verify(
          { name: "ML-DSA-65", context: ownContext },
          imported,
          signature,
          ownContent
        ),
        true,
        "negative vector verifies under its own context"
      );
      assert.equal(
        await subtle.verify(
          { name: "ML-DSA-65", context: Buffer.from(fixture.context) },
          imported,
          signature,
          content
        ),
        false,
        "negative vector does not verify under the fixed context"
      );
    }
  });
}
