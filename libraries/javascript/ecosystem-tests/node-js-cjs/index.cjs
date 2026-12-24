const sw = require("standardwebhooks");
const { Webhook, WebhookVerificationError } = require("standardwebhooks");

if (Webhook !== sw.Webhook || WebhookVerificationError !== sw.WebhookVerificationError) {
  throw new Error("destructured require doesn't match the module object");
}

import("./shared/cases.mjs")
  .then(async ({ runCases, runAsyncCases }) => {
    runCases(sw);
    await runAsyncCases(sw);
  })
  .catch((e) => {
    console.error(e);
    process.exit(1);
  });
