import defaultExport, * as sw from "standardwebhooks";
import { Webhook } from "standardwebhooks";
import { runCases } from "./shared/cases.mjs";

if (Webhook !== sw.Webhook || Webhook !== defaultExport.Webhook) {
  throw new Error("named import doesn't match the namespace or default import");
}

runCases(sw);
