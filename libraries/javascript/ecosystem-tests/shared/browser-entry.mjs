// The entry point that browser projects bundle: runs the cases in the page and reports the result
// on window.__ecosystemResult, which browser.mjs waits for.
import * as sw from "standardwebhooks";
import { runCases } from "./cases.mjs";

try {
  runCases(sw);
  window.__ecosystemResult = { passed: true };
} catch (e) {
  window.__ecosystemResult = { passed: false, error: String(e && e.stack ? e.stack : e) };
}
