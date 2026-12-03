import * as sw from "standardwebhooks";
import { runCases, symmetricCases } from "./shared/cases.mjs";

// Loading the package must not load @stablelib/ed25519, whose RNG calls require("crypto") while
// loading: esbuild's ESM output replaces require with a shim that throws (#398).
runCases(sw, symmetricCases);
