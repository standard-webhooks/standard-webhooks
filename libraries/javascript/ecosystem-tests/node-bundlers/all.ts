import * as sw from "standardwebhooks";
import { runAsyncCases, runCases } from "./shared/cases.mjs";

async function main(): Promise<void> {
  runCases(sw);
  await runAsyncCases(sw);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
