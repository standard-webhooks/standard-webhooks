// A bare specifier, resolved from node_modules: "npm:standardwebhooks" would fetch the published
// copy from the registry rather than the tarball under test.
import * as sw from "standardwebhooks";
import { cases, mldsaCasesForRuntime } from "./shared/cases.mjs";

const mldsaCases = await mldsaCasesForRuntime();

for (const [name, fn] of Object.entries(cases)) {
  Deno.test(name, () => fn(sw));
}

for (const [name, fn] of Object.entries(mldsaCases)) {
  Deno.test(name, () => fn(sw));
}
