import { defineConfig } from "tsdown";

export default defineConfig({
  entry: ["src/index.ts"],
  // CommonJS as dist/index.js (so `main` and old module resolution keep working) and ESM as
  // dist/index.mjs, each with its own type declarations
  format: ["cjs", "esm"],
  outExtensions: ({ format }) => ({
    js: format === "cjs" ? ".js" : ".mjs",
    dts: format === "cjs" ? ".d.ts" : ".d.mts",
  }),
  dts: true,
  platform: "neutral",
  target: "es2022",
  // The crypto and base64 libraries are ESM-only, so they're bundled in: CommonJS users can
  // load them on any Node version, and the package has no runtime dependencies.
  deps: {
    alwaysBundle: [/^@noble\//, /^@scure\//],
    // ...and nothing else gets bundled in
    onlyBundle: [/^@noble\//, /^@scure\//],
  },
  // ed25519 goes in its own chunk. With `"sideEffects": false` in package.json, bundlers can
  // then drop that file whole for anyone who doesn't use the asymmetric classes. Bundled into
  // index.mjs, noble's own `"sideEffects": false` would be lost, and its top-level code
  // (e.g. `Point.BASE = G`) would keep it in every bundle.
  outputOptions: {
    codeSplitting: {
      groups: [
        { name: "ed25519", test: /[\\/]@noble[\\/]ed25519[\\/]/ },
        { name: "hashes", test: /[\\/]@noble[\\/]hashes[\\/]/ },
        { name: "ml-dsa", test: /[\\/]@noble[\\/]post-quantum[\\/]/ },
      ],
    },
  },
  sourcemap: true,
  clean: true,
});
