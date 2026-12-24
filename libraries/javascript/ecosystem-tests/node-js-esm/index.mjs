import defaultExport, * as namespace from "standardwebhooks";
import {
  Webhook,
  WebhookAsymmetric,
  WebhookAsymmetricSigner,
  WebhookMlDsa,
  WebhookMlDsaSigner,
  WebhookVerificationError,
} from "standardwebhooks";
import { runAsyncCases, runCases } from "./shared/cases.mjs";

const named = { Webhook, WebhookAsymmetric, WebhookAsymmetricSigner, WebhookVerificationError };
for (const [name, value] of Object.entries(named)) {
  if (value !== defaultExport[name] || value !== namespace[name]) {
    throw new Error(`named import ${name} doesn't match the default export`);
  }
}

const mlDsaNamed = { WebhookMlDsa, WebhookMlDsaSigner };
for (const [name, value] of Object.entries(mlDsaNamed)) {
  if (value !== defaultExport[name] || value !== namespace[name]) {
    throw new Error(`named import ${name} doesn't match the default export`);
  }
}

runCases(named);
await runAsyncCases(namespace);
