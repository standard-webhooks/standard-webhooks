import * as sw from "standardwebhooks";
import { asymmetricCases, runCases } from "./shared/cases.mjs";

runCases(sw, asymmetricCases);
