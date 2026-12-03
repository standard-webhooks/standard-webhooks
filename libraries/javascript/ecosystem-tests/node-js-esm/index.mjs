import defaultExport, * as namespace from "standardwebhooks";
import {
  Webhook,
  WebhookAsymmetric,
  WebhookAsymmetricSigner,
  WebhookVerificationError,
} from "standardwebhooks";
import { runCases } from "./shared/cases.mjs";

const named = { Webhook, WebhookAsymmetric, WebhookAsymmetricSigner, WebhookVerificationError };
for (const [name, value] of Object.entries(named)) {
  if (value !== defaultExport[name] || value !== namespace[name]) {
    throw new Error(`named import ${name} doesn't match the default export`);
  }
}

runCases(named);
