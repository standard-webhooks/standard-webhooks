Typescript/Javascript library for Standard Webhooks 

# Example

Verifying a webhook payload:

```javascript
import { Webhook } from "standardwebhooks"

const wh = new Webhook(base64_secret);
wh.verify(webhook_payload, webhook_headers);
```

`webhook_payload` must be the raw request body exactly as received, before any JSON parsing.
Pass it as a `Buffer` or `Uint8Array` to verify the bytes as sent, including bodies that aren't
valid UTF-8. A string is verified as its UTF-8 encoding.

## Asymmetric signatures

Verifying a webhook signed with asymmetric (`v2a`) signatures, using the producer's public keys
and the endpoint ID it shared with you:

```javascript
import { WebhookAsymmetric } from "standardwebhooks"

const wh = new WebhookAsymmetric(endpoint_id, ["whpk_..."]);
wh.verify(webhook_payload, webhook_headers);
```

Webhooks signed with any of the public keys are accepted, so keys can be rotated by adding the
new key to the list. Put the newest key first: it's the one used for endpoint verification.

### Signing (asymmetric)

It's recommended to generate and hold the private key in a KMS or an HSM. Build the hash to sign,
sign it with your HSM (pure ed25519), and format the signature for the `webhook-signature` header:

```javascript
import { WebhookAsymmetric } from "standardwebhooks"

const digest = WebhookAsymmetric.signedContentHash(endpoint_id, msg_id, timestamp, payload);
const rawSignature = await yourHsm.signEd25519(digest); // 64 bytes
const signature = WebhookAsymmetric.formatSignature(rawSignature);

// The public key to share with consumers ("whpk_..."). Accepts the raw 32 byte key or its DER
// encoded SubjectPublicKeyInfo (e.g. what AWS KMS GetPublicKey returns).
const publicKey = WebhookAsymmetric.formatPublicKey(await yourHsm.getPublicKey());
```

If you hold the private key yourself (`whsk_...`), use `WebhookAsymmetricSigner`. One key pair
can serve all endpoints, so the endpoint ID is passed to each call:

```javascript
import { WebhookAsymmetricSigner } from "standardwebhooks"

const signer = new WebhookAsymmetricSigner("whsk_...");
const signature = signer.sign(endpoint_id, msg_id, timestamp, payload);
const publicKey = signer.publicKey(); // "whpk_...", share it with consumers
```

Responding to [endpoint verification](../../spec/extensions/endpoint-verification.md):

```javascript
const challenge = webhook_headers["webhook-challenge"];
if (challenge) {
  response_headers["webhook-challenge-response"] = wh.endpointVerificationResponse(challenge);
  // Not a webhook delivery: respond (e.g. with 204 No Content) without processing the body
  return;
}
```

Verifying the response as a producer (throws `WebhookVerificationError` if it doesn't match):

```javascript
wh.verifyEndpointVerificationResponse(challenge, response_headers["webhook-challenge-response"]);
```

## Experimental ML-DSA-65 signatures

> **Experimental.** `v3h` is not an accepted Standard Webhooks scheme. The TypeScript and Go SDKs support it; other SDKs may not verify it.

The library supports pure ML-DSA-65 (FIPS 204) signatures without prehash. The API is asynchronous.

Verifying a webhook:

```javascript
import { WebhookMlDsa } from "standardwebhooks"

const wh = new WebhookMlDsa(endpoint_id, ["whpqpk_..."], { provider: "auto" });
await wh.verify(webhook_payload, webhook_headers);
```

Configure only trusted public keys (`whpqpk_`, 1952 bytes). Do not take a key, endpoint ID, or algorithm from request headers. The verifier accepts any configured key, so rotate keys by adding the new key to the list. The endpoint ID must not be empty and must not contain `.`.

Pass `webhook_payload` as the raw request body exactly as received, before JSON parsing. Pass a `Buffer` or `Uint8Array` for binary bodies. A string is verified as its UTF-8 encoding.

The signed content is `endpoint_id.msg_id.timestamp.payload` with the fixed UTF-8 context `standard-webhooks/v3h`. The signature token is `v3h,<base64 signature>`.

The verifier limits the signature header to 32,768 UTF-8 bytes and 32 space-delimited tokens. It considers at most 8 `v3h` tokens. The base64 body must have 4,412 characters and decode to 3,309 bytes. It checks the timestamp before verification and rejects timestamps outside 5 minutes.

The `provider` option selects the implementation:

- `auto` (default) uses native WebCrypto ML-DSA-65 when the runtime supports the fixed context. Otherwise it uses the portable JavaScript implementation.
- `native` requires native WebCrypto ML-DSA-65. It rejects a runtime without support or without fixed-context support.
- `portable` uses `@noble/post-quantum` and never calls WebCrypto sign or verify.

Signing with a local seed (`whpqsk_` followed by the 32 byte seed):

```javascript
import { WebhookMlDsaSigner } from "standardwebhooks"

const signer = new WebhookMlDsaSigner("whpqsk_...", { provider: "auto" });
const signature = await signer.sign(endpoint_id, msg_id, timestamp, payload);
const publicKey = await signer.publicKey(); // "whpqpk_...", share it with consumers
```

Limitations:

- The portable implementation uses `@noble/post-quantum` 0.8.1. It has no independent audit and does not claim constant-time execution. Use native WebCrypto when your threat model requires a reviewed native implementation.
- Native ML-DSA-65 availability differs by runtime. For example, Node.js 22 has no native ML-DSA-65 and uses the portable provider under `auto`.
- Portable verification and signing run JavaScript on the event loop. A large verification count adds CPU load.
- The verifier does not store message IDs. Use `webhook-id` as an idempotency key to prevent replay within the timestamp tolerance.

# Development

## Requirements

 - node
 - npm

## Building the library
```sh
npm install
npm run build
```

## Contributing

Before opening a PR be sure to format your code!

```sh
npm run check:fix
```

## Running Tests

Simply run:

```sh
npm test
```

# License

MIT. The package bundles [`@noble/hashes`](https://github.com/paulmillr/noble-hashes),
[`@noble/ed25519`](https://github.com/paulmillr/noble-ed25519),
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) and
[`@scure/base`](https://github.com/paulmillr/scure-base), also MIT: their licenses are in
`dist/THIRD_PARTY_LICENSES`.
