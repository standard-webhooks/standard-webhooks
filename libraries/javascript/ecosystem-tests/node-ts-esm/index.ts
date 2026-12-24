import defaultExport, * as sw from "standardwebhooks";
import { Webhook } from "standardwebhooks";
import { runAsyncCases, runCases } from "./shared/cases.mjs";

if (Webhook !== sw.Webhook || Webhook !== defaultExport.Webhook) {
  throw new Error("named import doesn't match the namespace or default import");
}

async function main(): Promise<void> {
  runCases(sw);
  await runAsyncCases(sw);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
