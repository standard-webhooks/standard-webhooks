import * as sw from "standardwebhooks";
import { Webhook } from "standardwebhooks";

if (Webhook !== sw.Webhook) {
  throw new Error("named import doesn't match the namespace import");
}

async function main(): Promise<void> {
  // Compiled to require(), which loads the ESM cases.mjs on Node versions with require(esm).
  const { runCases, runAsyncCases } = await import("./shared/cases.mjs");
  runCases(sw);
  await runAsyncCases(sw);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
