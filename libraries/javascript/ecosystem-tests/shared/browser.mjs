// Serves a built directory over HTTP, opens its index.html in headless Chromium, and waits for
// the page to report its result (see browser-entry.mjs). Exits non-zero if the page fails.
//
// Usage: node shared/browser.mjs <dir>
// Needs playwright-core in the project, and Chromium (npx playwright-core install chromium).

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { chromium } from "playwright-core";

const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".map": "application/json",
};

const root = path.resolve(process.argv[2] ?? "dist");
const server = http.createServer((req, res) => {
  const urlPath = new URL(req.url, "http://localhost").pathname;
  const file = path.join(root, urlPath === "/" ? "index.html" : urlPath);
  if (!file.startsWith(root) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${server.address().port}/`;

const browser = await chromium.launch();
let ok = false;
try {
  const page = await browser.newPage();
  page.on("console", (msg) => console.log(`[browser] ${msg.text()}`));
  page.on("pageerror", (e) => console.log(`[browser] uncaught: ${e.stack ?? e}`));
  await page.goto(url);
  const result = await page.waitForFunction(() => window.__ecosystemResult, null, {
    timeout: 30_000,
  });
  const { passed, error } = await result.jsonValue();
  if (!passed) console.log(`[browser] failed: ${error}`);
  ok = passed;
} catch (e) {
  console.log(`[browser] ${e.stack ?? e}`);
} finally {
  await browser.close();
  server.close();
}
process.exit(ok ? 0 : 1);
