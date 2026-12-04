// Tests of the built package (dist/), as users load it: the CommonJS and ESM builds, and
// tree-shaking of ed25519 when bundled. Run `npm run build` first (`npm test` does).
import * as assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { build } from "esbuild";

const dist = join(import.meta.dirname, "..", "dist");
const require = createRequire(import.meta.url);

const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const secretKey = `whsk_${Buffer.alloc(32, 7).toString("base64")}`;

function roundTrip(lib) {
  const timestamp = new Date();
  const payload = '{"test": 1}';

  const wh = new lib.Webhook(secret);
  const signature = wh.sign("msg_1", timestamp, payload);
  const headers = {
    "webhook-id": "msg_1",
    "webhook-timestamp": Math.floor(timestamp.getTime() / 1000).toString(),
    "webhook-signature": signature,
  };
  assert.deepEqual(wh.verify(payload, headers), { test: 1 });

  const signer = new lib.WebhookAsymmetricSigner(secretKey);
  const verifier = new lib.WebhookAsymmetric("ep_1", [signer.publicKey()]);
  headers["webhook-signature"] = signer.sign("ep_1", "msg_1", timestamp, payload);
  assert.deepEqual(verifier.verify(payload, headers), { test: 1 });
  headers["webhook-signature"] = signer.sign("ep_2", "msg_1", timestamp, payload);
  assert.throws(() => verifier.verify(payload, headers), lib.WebhookVerificationError);
}

test("the CommonJS build signs and verifies", () => {
  roundTrip(require(join(dist, "index.js")));
});

test("the ESM build signs and verifies", async () => {
  roundTrip(await import(join(dist, "index.mjs")));
});

/** The files of dist/ that end up in a browser bundle of `contents`. */
async function bundledDistFiles(contents) {
  const result = await build({
    stdin: { contents, resolveDir: dist },
    bundle: true,
    write: false,
    metafile: true,
    format: "esm",
    platform: "browser",
    minify: true,
  });
  const [output] = Object.values(result.metafile.outputs);
  return Object.entries(output.inputs)
    .filter(([, input]) => input.bytesInOutput > 0)
    .map(([path]) => path.split("/").pop());
}

const ed25519Chunk = readdirSync(dist).find(
  (file) => file.startsWith("ed25519-") && file.endsWith(".mjs")
);

test("the ESM build has an ed25519 chunk", () => {
  assert.ok(ed25519Chunk, `no ed25519 chunk in ${readdirSync(dist).join(", ")}`);
});

test("bundles that only use Webhook leave ed25519 out", async () => {
  const files = await bundledDistFiles(
    'import { Webhook } from "./index.mjs"; console.log(new Webhook("whsec_AAAA"));'
  );
  assert.ok(files.includes("index.mjs"), files.join(", "));
  assert.ok(!files.includes(ed25519Chunk), files.join(", "));
});

test("bundles that use WebhookAsymmetric include ed25519", async () => {
  // So the test above can't pass for the wrong reason (e.g. the chunk being renamed)
  const files = await bundledDistFiles(
    'import { WebhookAsymmetric } from "./index.mjs"; console.log(WebhookAsymmetric);'
  );
  assert.ok(files.includes(ed25519Chunk), files.join(", "));
});

test("THIRD_PARTY_LICENSES has the license of every bundled package", () => {
  const licenses = readFileSync(join(dist, "THIRD_PARTY_LICENSES"), "utf8");
  for (const name of ["@noble/ed25519", "@noble/hashes", "@scure/base"]) {
    assert.match(licenses, new RegExp(`^${name}@\\S+ \\(MIT\\)$`, "m"), name);
  }
  assert.match(licenses, /Permission is hereby granted/);
});
