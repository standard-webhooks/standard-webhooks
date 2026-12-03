import { test } from "bun:test";
import * as sw from "standardwebhooks";
import { cases } from "./shared/cases.mjs";

for (const [name, fn] of Object.entries(cases)) {
  test(name, () => fn(sw));
}
