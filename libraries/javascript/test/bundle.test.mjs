// Checks the built package (dist/) works when bundled with esbuild for Node, as ESM and as
// CommonJS, and when loaded with require(). Bundled ESM output can't require() Node built-ins,
// so a dependency doing that while loading crashes the bundle (#398).
import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const dist = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "standardwebhooks-bundle-"));
after(() => rmSync(dir, { recursive: true, force: true }));

// Signs and verifies both symmetric and asymmetric signatures, then prints "ok"
const entry = join(dir, "entry.mjs");
writeFileSync(
  entry,
  `
import { Webhook, WebhookAsymmetric, WebhookAsymmetricSigner } from ${JSON.stringify(dist)};

const now = new Date();
const headers = (signature) => ({
  "webhook-id": "msg_1",
  "webhook-timestamp": String(Math.floor(now.getTime() / 1000)),
  "webhook-signature": signature,
});

const wh = new Webhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
wh.verify("{}", headers(wh.sign("msg_1", now, "{}")));

const signer = new WebhookAsymmetricSigner("whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY=");
const asym = new WebhookAsymmetric("ep_1", [signer.publicKey()]);
asym.verify("{}", headers(signer.sign("ep_1", "msg_1", now, "{}")));

console.log("ok");
`
);

for (const format of ["esm", "cjs"]) {
  test(`esbuild ${format} bundle for node loads and verifies`, async () => {
    const outfile = join(dir, `out.${format === "esm" ? "mjs" : "cjs"}`);
    await esbuild.build({
      entryPoints: [entry],
      bundle: true,
      platform: "node",
      format,
      outfile,
      logLevel: "silent",
    });
    assert.equal(execFileSync(process.execPath, [outfile], { encoding: "utf8" }), "ok\n");
  });
}

test("require() loads the package", () => {
  const { Webhook } = createRequire(import.meta.url)(dist);
  assert.equal(typeof Webhook, "function");
});
