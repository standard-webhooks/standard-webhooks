// Tests of the built package (dist/), as users load it: the CommonJS and ESM builds, and
// tree-shaking of ed25519 when bundled. Run `npm run build` first (`npm test` does).
import * as assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { build } from "esbuild";

const dist = join(import.meta.dirname, "..", "dist");
const require = createRequire(import.meta.url);

const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const secretKey = `whsk_${Buffer.alloc(32, 7).toString("base64")}`;
const mldsaSecretKey = `whpqsk_${Buffer.alloc(32, 7).toString("base64")}`;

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

async function mlDsaRoundTrip(lib) {
  const timestamp = new Date();
  const payload = '{"test": 1}';

  const signer = new lib.WebhookMlDsaSigner(mldsaSecretKey, { provider: "portable" });
  const publicKey = await signer.publicKey();
  const verifier = new lib.WebhookMlDsa("ep_1", [publicKey], { provider: "portable" });
  const signature = await signer.sign("ep_1", "msg_1", timestamp, payload);
  assert.ok(signature.startsWith("v3h,"));
  const headers = {
    "webhook-id": "msg_1",
    "webhook-timestamp": Math.floor(timestamp.getTime() / 1000).toString(),
    "webhook-signature": signature,
  };
  assert.deepEqual(await verifier.verify(payload, headers), { test: 1 });
  headers["webhook-signature"] = await signer.sign("ep_2", "msg_1", timestamp, payload);
  await assert.rejects(verifier.verify(payload, headers), lib.WebhookVerificationError);
}

test("the CommonJS build signs and verifies", () => {
  roundTrip(require(join(dist, "index.js")));
});

test("the ESM build signs and verifies", async () => {
  roundTrip(await import(join(dist, "index.mjs")));
});

test("the CommonJS build signs and verifies ML-DSA", async () => {
  await mlDsaRoundTrip(require(join(dist, "index.js")));
});

test("the ESM build signs and verifies ML-DSA", async () => {
  await mlDsaRoundTrip(await import(join(dist, "index.mjs")));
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
function bundledSourceChunk(fragment) {
  return readdirSync(dist)
    .filter((file) => file.endsWith(".mjs") && file !== "index.mjs")
    .find((file) => {
      const map = join(dist, `${file}.map`);
      return existsSync(map) && readFileSync(map, "utf8").includes(fragment);
    });
}

const mlDsaChunk =
  bundledSourceChunk("node_modules/@noble/post-quantum/") ??
  readdirSync(dist).find((file) => file.startsWith("ml-dsa-") && file.endsWith(".mjs"));

test("the ESM build has an ed25519 chunk", () => {
  assert.ok(ed25519Chunk, `no ed25519 chunk in ${readdirSync(dist).join(", ")}`);
});

test("the ESM build has an ML-DSA chunk", () => {
  assert.ok(mlDsaChunk, `no ml-dsa chunk in ${readdirSync(dist).join(", ")}`);
});

test("bundles that only use Webhook leave ed25519 and ML-DSA out", async () => {
  const files = await bundledDistFiles(
    'import { Webhook } from "./index.mjs"; console.log(new Webhook("whsec_AAAA"));'
  );
  assert.ok(files.includes("index.mjs"), files.join(", "));
  assert.ok(!files.includes(ed25519Chunk), files.join(", "));
  assert.ok(!files.includes(mlDsaChunk), files.join(", "));
});

test("bundles that use WebhookAsymmetric include ed25519 and leave ML-DSA out", async () => {
  // So the test above can't pass for the wrong reason (e.g. the chunk being renamed)
  const files = await bundledDistFiles(
    'import { WebhookAsymmetric } from "./index.mjs"; console.log(WebhookAsymmetric);'
  );
  assert.ok(files.includes(ed25519Chunk), files.join(", "));
  assert.ok(!files.includes(mlDsaChunk), files.join(", "));
});

test("bundles that use WebhookMlDsa include ML-DSA", async () => {
  const files = await bundledDistFiles(
    'import { WebhookMlDsa } from "./index.mjs"; console.log(WebhookMlDsa);'
  );
  assert.ok(files.includes(mlDsaChunk), files.join(", "));
});

test("THIRD_PARTY_LICENSES has the license of every bundled package", () => {
  const licenses = readFileSync(join(dist, "THIRD_PARTY_LICENSES"), "utf8");
  for (const name of ["@noble/ed25519", "@noble/hashes", "@scure/base"]) {
    assert.match(licenses, new RegExp(`^${name}@\\S+ \\(MIT\\)$`, "m"), name);
  }
  assert.match(licenses, /Permission is hereby granted/);
});

test("THIRD_PARTY_LICENSES lists every package in the source maps", () => {
  const licenses = readFileSync(join(dist, "THIRD_PARTY_LICENSES"), "utf8");
  const packages = new Set();
  for (const file of readdirSync(dist).filter((f) => f.endsWith(".map"))) {
    const { sources } = JSON.parse(readFileSync(join(dist, file), "utf8"));
    for (const source of sources) {
      const match = source.match(/node_modules\/((?:@[^/]+\/)?[^/]+)\//);
      if (match) {
        packages.add(match[1]);
      }
    }
  }
  assert.ok(packages.size > 0, "no bundled packages found");
  for (const name of packages) {
    assert.match(
      licenses,
      new RegExp(
        `^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}@\\S+ \\((MIT)\\)$`,
        "m"
      ),
      name
    );
  }
});
