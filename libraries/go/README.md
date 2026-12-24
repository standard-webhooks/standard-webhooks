Go library for Standard Webhooks

# Example

Verifying a webhook payload:

```go
import (
    standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

wh, err := standardwebhooks.NewWebhook(base64Secret)
err = wh.Verify(webhookPayload, webhookHeaders)
```

## Asymmetric signatures

Verifying a webhook payload signed with asymmetric (`v2a`) signatures, using the public keys and the endpoint ID shared by the producer:

```go
wh, err := standardwebhooks.NewWebhookAsymmetric("ep_...", []string{"whpk_..."})
err = wh.Verify(webhookPayload, webhookHeaders)
```

A webhook is accepted if it was signed by any of the public keys in the list, so keys can be rotated by adding the new key to the list. Put the newest key first: it's the one used for responding to endpoint verification.

### Signing (asymmetric)

It's recommended to generate and hold the private key in a KMS or an HSM. Build the hash to sign, sign it with your HSM (pure ed25519), and format the signature for the `webhook-signature` header:

```go
digest, err := standardwebhooks.AsymmetricSignedContentHash("ep_...", msgID, timestamp, payload)
rawSignature := yourHSM.SignEd25519(digest) // 64 bytes
signature, err := standardwebhooks.FormatAsymmetricSignature(rawSignature)

// The public key to share with consumers ("whpk_..."). Accepts the raw 32 byte key or its DER
// encoded SubjectPublicKeyInfo (e.g. what AWS KMS GetPublicKey returns).
publicKey, err := standardwebhooks.FormatAsymmetricPublicKey(yourHSM.PublicKey())
```

If you hold the private key yourself (`whsk_...`), use `WebhookAsymmetricSigner`. One key pair can serve all endpoints, so the endpoint ID is passed to each call:

```go
signer, err := standardwebhooks.NewWebhookAsymmetricSigner("whsk_...")
signature, err := signer.Sign("ep_...", msgID, timestamp, payload)
publicKey := signer.PublicKey() // "whpk_...", share it with consumers
```

## Experimental ML-DSA-65 signatures

> **Experimental.** `v3h` is not an accepted Standard Webhooks scheme and is not for production use.

The library supports synchronous pure ML-DSA-65 (FIPS 204) signatures without prehash.

Verifying a webhook:

```go
wh, err := standardwebhooks.NewWebhookMlDsa("ep_...", []string{"whpqpk_..."})
err = wh.Verify(webhookPayload, webhookHeaders)
```

Configure only trusted public keys (`whpqpk_`, 1952 bytes). Do not take a key, endpoint ID, or algorithm from request headers. The verifier accepts any configured key, so rotate keys by adding the new key to the list. The endpoint ID must not be empty and must not contain `.`.

Pass `webhookPayload` as the raw request body bytes exactly as received, before JSON parsing. A binary body is verified byte for byte.

The signed content is `endpoint_id.msg_id.timestamp.payload` with the fixed UTF-8 context `standard-webhooks/v3h`. A different context, key, endpoint ID, message ID, timestamp, or payload does not verify. The signature token is `v3h,<base64 signature>`.

The key and signature sizes are:

- Public key: `whpqpk_` followed by base64 of the 1952 byte ML-DSA-65 public key.
- Secret seed: `whpqsk_` followed by base64 of the 32 byte seed.
- Signature: `v3h,` followed by base64 of the 3309 byte signature. The base64 body has 4412 characters.

The verifier limits the signature header to 32,768 UTF-8 bytes and 32 space-delimited tokens. It considers at most 8 `v3h` tokens. The base64 body must have 4412 characters before decode. It checks the timestamp is within 5 minutes before verification. For `v1`, `v2a`, and `v3h`, the timestamp header must be a canonical integer.

Signing with a local seed:

```go
signer, err := standardwebhooks.NewWebhookMlDsaSigner("whpqsk_...")
signature, err := signer.Sign("ep_...", msgID, timestamp, payload)
publicKey := signer.PublicKey() // "whpqpk_...", share it with consumers
```

Limitations:

- Go 1.27 or later uses the standard library `crypto/mldsa` package. Older Go toolchains compile the API, but the ML-DSA constructors return `ErrMlDsaUnsupported`.
- The verifier does not store message IDs. Use `webhook-id` as an idempotency key to prevent replay within the timestamp tolerance.

## Endpoint verification

Responding to [endpoint verification](../../spec/extensions/endpoint-verification.md):

```go
if challenge := r.Header.Get(standardwebhooks.HeaderWebhookChallenge); challenge != "" {
    w.Header().Set(standardwebhooks.HeaderWebhookChallengeResponse, wh.EndpointVerificationResponse(challenge))
    // Not a webhook delivery: respond without processing the body
    w.WriteHeader(http.StatusNoContent)
    return
}
```

Producers can verify the `webhook-challenge-response` header with `wh.VerifyEndpointVerificationResponse(challenge, header)`.

Both work the same way with `WebhookAsymmetric`.

# Development

## Requirements

 - go >= 1.21

## Contributing

Before opening a PR be sure to format your code!

```sh
go fmt ./...
```

## Running Tests

Simply run:

```sh
go test ./...
```

## Publishing

Releases use go modules and are automatically published by tagging the release commit.
