# Ecosystem tests

These check that the published package works for the people who install it: across Node.js
versions, module systems, TypeScript settings, bundlers, browsers, and other runtimes.

The runner packs the library with `npm pack` (as published, with only the files in `"files"`),
copies each project to a temp directory, installs the tarball there, and runs the project's
steps. Every project runs the same cases from `shared/cases.mjs`, and TypeScript projects also
type check `shared/type-tests.ts`.

Inspired by the [ecosystem tests of the Anthropic TypeScript SDK](https://github.com/anthropics/anthropic-sdk-typescript/tree/main/ecosystem-tests).

## Running

From `libraries/javascript`, after `npm ci`:

```sh
npm run test:ecosystem                          # pack, then run every project
npm run test:ecosystem -- node-ts-esm 'browser-*'  # only some projects (globs work)
npm run test:ecosystem -- --list                # list the projects
npm run test:ecosystem -- --skip-pack           # reuse the last tarball
npm run test:ecosystem -- --only node           # only the Node.js projects (or --only non-node)
npm run test:ecosystem -- --jobs 4              # run projects in parallel
npm run test:ecosystem -- --keep                # keep the temp copies (failed ones always are)
```

A project whose `requires` binaries (e.g. `deno`, `bun`) aren't installed is skipped, unless it
was named outright. The browser projects download Chromium through playwright-core on first use.

CI runs `--only node` once per supported Node.js major, and `--only non-node` once
(`.github/workflows/javascript-ecosystem-tests.yml`).

## Adding a project

Create a directory with a `project.json`:

```json
{
  "description": "What this project covers",
  "node": true,
  "requires": ["node"],
  "packageManager": "npm",
  "steps": [["npx", "tsc", "-p", "."], ["node", "index.js"]]
}
```

- `node`: whether the project runs on Node.js itself (`--only node`) or elsewhere (`--only non-node`).
- `requires`: binaries that must be installed for the project to run.
- `minNodeVersion` (optional): skip on older Node.js majors.
- `knownFailure` (optional): why the project is expected to fail. It then reports XFAIL when it
  fails, and XPASS, which fails the run, once it passes: remove `knownFailure` then.

Pin dependencies exactly and commit the `package-lock.json`. Don't list `standardwebhooks` in
`package.json`: the runner installs the tarball. Import the cases from `./shared/cases.mjs`;
the runner copies `shared/` into the project.
