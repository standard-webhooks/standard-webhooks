import * as sw from "standardwebhooks";
import { runAsyncCases, runCases } from "./shared/cases.mjs";

runCases(sw);
runAsyncCases(sw).catch((e) => {
  console.error(e);
  process.exit(1);
});
