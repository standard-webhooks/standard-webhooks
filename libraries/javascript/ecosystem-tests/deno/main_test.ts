// A bare specifier, resolved from node_modules: "npm:standardwebhooks" would fetch the published
// copy from the registry rather than the tarball under test.
import * as sw from "standardwebhooks";
import { cases } from "./shared/cases.mjs";

for (const [name, fn] of Object.entries(cases)) {
  Deno.test(name, () => fn(sw));
}
