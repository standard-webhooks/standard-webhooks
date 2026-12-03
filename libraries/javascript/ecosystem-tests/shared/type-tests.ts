// Compile-time checks of the published types. Each TypeScript project type checks this file
// (it is never run), so a broken or missing declaration fails `tsc`.
import {
  Webhook,
  WebhookAsymmetric,
  WebhookAsymmetricSigner,
  type WebhookOptions,
  type WebhookUnbrandedRequiredHeaders,
  WebhookVerificationError,
  type VerifyOptions,
} from "standardwebhooks";

export function typeTests(): void {
  const options: WebhookOptions = { format: "raw" };
  const wh = new Webhook(new Uint8Array(32), options);
  const sig: string = wh.sign("msg", new Date(), "{}");
  const headers: WebhookUnbrandedRequiredHeaders = {
    "webhook-id": "msg",
    "webhook-timestamp": "0",
    "webhook-signature": sig,
  };
  const verifyOptions: VerifyOptions = { jsonParse: false };
  const _parsed: unknown = wh.verify(new Uint8Array(0), headers, verifyOptions);

  // @ts-expect-error the timestamp is a Date
  wh.sign("msg", 0, "{}");
  // @ts-expect-error a number isn't a payload
  wh.verify(1, headers);

  const signer = new WebhookAsymmetricSigner("whsk_");
  const _pk: string = signer.publicKey();
  const asym = new WebhookAsymmetric("ep", [_pk]);
  asym.verifyEndpointVerificationResponse("c", asym.endpointVerificationResponse("c"));
  const _hash: Uint8Array = WebhookAsymmetric.signedContentHash("ep", "msg", new Date(), "");
  const _fmt: string = WebhookAsymmetric.formatSignature(new Uint8Array(64));

  const err: Error = new WebhookVerificationError("x");
  void err;
}
