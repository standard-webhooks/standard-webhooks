import * as sw from "standardwebhooks";
import { asymmetricCases, mldsaCases, runCases, runAsyncCases } from "./shared/cases.mjs";

runCases(sw, asymmetricCases);
runAsyncCases(sw, mldsaCases).catch((e) => {
  console.error(e);
  process.exit(1);
});
