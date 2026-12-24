import { test } from "bun:test";
import * as sw from "standardwebhooks";
import { cases, mldsaCasesForRuntime } from "./shared/cases.mjs";

const mldsaCases = await mldsaCasesForRuntime();

for (const [name, fn] of Object.entries(cases)) {
  test(name, () => fn(sw));
}

for (const [name, fn] of Object.entries(mldsaCases)) {
  test(name, () => fn(sw));
}
