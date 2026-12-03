#!/usr/bin/env node
// Runs the ecosystem tests: packs the library with `npm pack`, installs the tarball into each
// project under this directory (a directory with a project.json), and runs the project's steps.
// See README.md. No dependencies, so it runs with plain `node`.

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LIB_DIR = path.resolve(HERE, "..");
const PACK_DIR = path.join(HERE, ".pack");
const TARBALL = path.join(PACK_DIR, "standardwebhooks.tgz");
// Paths not copied into a project's temp directory.
const COPY_SKIP = new Set(["node_modules", "dist", ".wrangler", "test-results"]);

const USAGE = `Usage: node ecosystem-tests/cli.mjs [options] [project-glob...]

Options:
  --list              List the projects and exit
  --skip-pack         Reuse ecosystem-tests/.pack/standardwebhooks.tgz
  --only node         Only the projects that run on the installed Node.js
  --only non-node     Only the other projects (browsers, Deno, Bun, workerd)
  --jobs N, -j N      Run N projects in parallel (default 1)
  --keep              Keep every project's temp directory (failed ones are always kept)
  -h, --help          Show this help`;

function parseArgs(argv) {
  const opts = { list: false, skipPack: false, only: null, jobs: 1, keep: false, patterns: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--list") opts.list = true;
    else if (arg === "--skip-pack") opts.skipPack = true;
    else if (arg === "--keep") opts.keep = true;
    else if (arg === "--only") {
      opts.only = argv[++i];
      if (opts.only !== "node" && opts.only !== "non-node") {
        fail(`--only takes "node" or "non-node", got ${opts.only}`);
      }
    } else if (arg === "--jobs" || arg === "-j") {
      opts.jobs = Number(argv[++i]);
      if (!Number.isInteger(opts.jobs) || opts.jobs < 1) fail("--jobs takes a positive integer");
    } else if (arg === "-h" || arg === "--help") {
      console.log(USAGE);
      process.exit(0);
    } else if (arg.startsWith("-")) fail(`unknown flag ${arg}\n\n${USAGE}`);
    else opts.patterns.push(arg);
  }
  return opts;
}

function fail(message) {
  console.error(message);
  process.exit(2);
}

function discoverProjects() {
  return fs
    .readdirSync(HERE, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(HERE, d.name, "project.json")))
    .map((d) => {
      const config = JSON.parse(fs.readFileSync(path.join(HERE, d.name, "project.json"), "utf8"));
      return { name: d.name, dir: path.join(HERE, d.name), ...config };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

function globToRegExp(glob) {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function hasBinary(name) {
  return spawnSync(name, ["--version"], { stdio: "ignore", shell: process.platform === "win32" })
    .status === 0;
}

function pack() {
  console.log("Packing the library (npm pack runs the build)...");
  fs.rmSync(PACK_DIR, { recursive: true, force: true });
  fs.mkdirSync(PACK_DIR, { recursive: true });
  const res = spawnSync("npm", ["pack", "--pack-destination", PACK_DIR], {
    cwd: LIB_DIR,
    stdio: ["ignore", "ignore", "inherit"],
  });
  if (res.status !== 0) fail("npm pack failed");
  // npm's --json output changed shape between versions, so find the tarball instead.
  const [filename] = fs.readdirSync(PACK_DIR).filter((f) => f.endsWith(".tgz"));
  fs.renameSync(path.join(PACK_DIR, filename), TARBALL);
}

function installCommands(packageManager) {
  // Relative to the project's temp directory, where .pack is copied next to it.
  const tgz = "../.pack/standardwebhooks.tgz";
  switch (packageManager) {
    case "npm":
      return [
        ["npm", "ci", "--no-audit", "--no-fund", "--ignore-scripts"],
        ["npm", "install", "--no-save", "--no-audit", "--no-fund", "--ignore-scripts", tgz],
      ];
    default:
      throw new Error(`unknown packageManager ${packageManager}`);
  }
}

function run(cmd, cwd, logStream) {
  return new Promise((resolve) => {
    logStream.write(`\n$ ${cmd.join(" ")}\n`);
    const child = spawn(cmd[0], cmd.slice(1), {
      cwd,
      env: { ...process.env, CI: process.env.CI ?? "1", FORCE_COLOR: "0", NO_COLOR: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout.pipe(logStream, { end: false });
    child.stderr.pipe(logStream, { end: false });
    child.on("error", (e) => {
      logStream.write(`${e}\n`);
      resolve(1);
    });
    child.on("close", (code) => resolve(code ?? 1));
  });
}

async function runProject(project, opts) {
  // <tmp>/standardwebhooks-ecosystem-XXXX/{<project>, .pack, shared}
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "standardwebhooks-ecosystem-"));
  const cwd = path.join(root, project.name);
  fs.cpSync(project.dir, cwd, {
    recursive: true,
    filter: (src) => !COPY_SKIP.has(path.basename(src)),
  });
  fs.cpSync(PACK_DIR, path.join(root, ".pack"), { recursive: true });
  // Projects import the shared files as ./shared/..., so a copy goes inside the project.
  fs.cpSync(path.join(HERE, "shared"), path.join(cwd, "shared"), { recursive: true });

  const logPath = path.join(root, "output.log");
  const log = fs.createWriteStream(logPath);
  const started = Date.now();

  let status = "PASS";
  for (const cmd of installCommands(project.packageManager)) {
    if ((await run(cmd, cwd, log)) !== 0) {
      status = "INSTALL_FAIL";
      break;
    }
  }
  if (status === "PASS") {
    for (const cmd of project.steps) {
      if ((await run(cmd, cwd, log)) !== 0) {
        status = "FAIL";
        break;
      }
    }
  }
  await new Promise((resolve) => log.end(resolve));

  if (project.knownFailure) {
    if (status === "FAIL") status = "XFAIL";
    else if (status === "PASS") status = "XPASS";
  }
  const failed = status === "FAIL" || status === "INSTALL_FAIL" || status === "XPASS";
  const seconds = ((Date.now() - started) / 1000).toFixed(1);
  const output = fs.readFileSync(logPath, "utf8");
  if (!failed && !opts.keep) fs.rmSync(root, { recursive: true, force: true });
  return { project, status, failed, seconds, output, root };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let projects = discoverProjects();

  if (opts.list) {
    for (const p of projects) {
      const flags = [p.node ? "node" : "non-node", p.knownFailure ? "known failure" : null]
        .filter(Boolean)
        .join(", ");
      console.log(`${p.name.padEnd(28)} ${p.description} (${flags})`);
    }
    return;
  }

  const explicit = new Set();
  if (opts.patterns.length > 0) {
    const regexps = opts.patterns.map(globToRegExp);
    projects = projects.filter((p) => regexps.some((r) => r.test(p.name)));
    if (projects.length === 0) fail(`no project matches ${opts.patterns.join(" ")}`);
    // A project named outright (not through a glob) fails instead of being skipped.
    for (const p of projects) if (opts.patterns.includes(p.name)) explicit.add(p.name);
  }
  if (opts.only === "node") projects = projects.filter((p) => p.node);
  if (opts.only === "non-node") projects = projects.filter((p) => !p.node);

  const nodeMajor = Number(process.versions.node.split(".")[0]);
  const results = [];
  const runnable = [];
  for (const p of projects) {
    const missing = (p.requires ?? []).filter((bin) => !hasBinary(bin));
    let reason = null;
    if (missing.length > 0) reason = `missing ${missing.join(", ")}`;
    else if (p.minNodeVersion && nodeMajor < p.minNodeVersion) {
      reason = `needs Node.js >= ${p.minNodeVersion}`;
    }
    if (reason === null) runnable.push(p);
    else if (explicit.has(p.name)) {
      results.push({ project: p, status: "FAIL", failed: true, seconds: "0.0", output: reason });
    } else results.push({ project: p, status: "SKIP", failed: false, seconds: "0.0", reason });
  }

  if (!opts.skipPack) pack();
  else if (!fs.existsSync(TARBALL)) fail(`--skip-pack given, but ${TARBALL} doesn't exist`);

  console.log(`Running ${runnable.length} project(s) on Node.js ${process.versions.node}...`);
  const queue = [...runnable];
  await Promise.all(
    Array.from({ length: Math.min(opts.jobs, queue.length) }, async () => {
      while (queue.length > 0) {
        const result = await runProject(queue.shift(), opts);
        console.log(`${result.status.padEnd(12)} ${result.project.name} (${result.seconds}s)`);
        results.push(result);
      }
    })
  );

  for (const r of results.filter((r) => r.failed)) {
    console.log(`\n===== ${r.project.name}: ${r.status} =====`);
    if (r.status === "XPASS") {
      console.log("Marked knownFailure, but passed: remove knownFailure from its project.json.");
    }
    console.log(r.output);
    if (r.root) console.log(`(kept in ${r.root})`);
  }

  console.log("\nSummary:");
  for (const r of results.sort((a, b) => a.project.name.localeCompare(b.project.name))) {
    console.log(`  ${r.status.padEnd(12)} ${r.project.name}${r.reason ? ` (${r.reason})` : ""}`);
  }
  if (results.some((r) => r.failed)) process.exit(1);
}

await main();
