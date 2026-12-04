// Writes dist/THIRD_PARTY_LICENSES: the license of every package bundled into dist/.
//
// The bundled packages are read from the build's sourcemaps, so the list always matches what
// was actually bundled. Run after the build (`npm run build` does).

import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const dist = join(root, "dist");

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
if (packages.size === 0) {
  throw new Error("No bundled packages found in dist/*.map: run the build first.");
}

const sections = [...packages].sort().map((name) => {
  const dir = join(root, "node_modules", name);
  const { version, license } = JSON.parse(
    readFileSync(join(dir, "package.json"), "utf8")
  );
  const licenseFile = ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE"]
    .map((f) => join(dir, f))
    .find((f) => existsSync(f));
  if (!licenseFile) {
    throw new Error(`${name} is bundled into dist/ but has no license file.`);
  }
  const text = readFileSync(licenseFile, "utf8").trim();
  return `${name}@${version} (${license})\n\n${text}`;
});

const header =
  "The standardwebhooks package bundles the following packages. Their licenses follow.";
const separator = `\n\n${"-".repeat(80)}\n\n`;
writeFileSync(
  join(dist, "THIRD_PARTY_LICENSES"),
  `${header}${separator}${sections.join(separator)}\n`
);
console.log(`Wrote dist/THIRD_PARTY_LICENSES: ${[...packages].sort().join(", ")}`);
