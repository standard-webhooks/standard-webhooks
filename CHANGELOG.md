# Changelog

All notable changes to the Standard Webhooks specification and libraries are
documented here.

## Unreleased

### Go

- Add experimental pure ML-DSA-65 (`v3h`) signatures behind the new
  synchronous `WebhookMlDsa` and `WebhookMlDsaSigner` types. The `v3h`
  scheme is not accepted and is not for production use.
  - The signed content is `endpoint_id.msg_id.timestamp.payload` with the
    fixed UTF-8 context `standard-webhooks/v3h`. The keys use `whpqpk_` and
    `whpqsk_` prefixes.
  - Go 1.27 and later use the standard library `crypto/mldsa` package with
    no new dependencies. Older Go versions compile the API but return
    `ErrMlDsaUnsupported`.
  - Verification applies the shared 32,768 byte signature header limit, a
    32 token limit, an 8 candidate limit per algorithm, and canonical
    integer timestamp validation for `v1`, `v2a`, and `v3h`. The `v2a`
    verifier requires the strict 88 character base64 signature body.

### JavaScript

- Add experimental pure ML-DSA-65 (`v3h`) signatures behind the new
  asynchronous `WebhookMlDsa` and `WebhookMlDsaSigner` classes. The `v3h`
  scheme is not accepted and is not for production use.
  - The signed content is `endpoint_id.msg_id.timestamp.payload` with the
    fixed UTF-8 context `standard-webhooks/v3h`. The keys use `whpqpk_` and
    `whpqsk_` prefixes.
  - The `provider` option selects `auto`, `native`, or `portable`. `auto`
    uses WebCrypto ML-DSA-65 when supported, and falls back to the bundled
    `@noble/post-quantum` implementation. `@noble/post-quantum` 0.8.1 has no
    independent audit and does not claim constant-time execution.
  - Verification applies a shared 32,768 byte signature header limit, a 32
    token limit, an 8 candidate limit per algorithm, and canonical integer
    timestamp validation for `v1`, `v2a`, and `v3h`.

## 1.4.2

A follow-up to 1.4.0 and 1.4.1, finishing the JavaScript library's support
for asymmetric signatures (#398). JavaScript users should use 1.4.2 instead
of 1.4.0 or 1.4.1. The other libraries are unchanged apart from the version.

### JavaScript

- Replaced `@stablelib/base64`, `@stablelib/ed25519` and `fast-sha256` with
  current versions of `@noble/hashes`, `@noble/ed25519` and `@scure/base`.
  They're bundled into the build, so the package no longer has any runtime
  dependencies.
  - Why: we were on old major versions of the stablelib packages (the
    `@stablelib/ed25519` 1.x we used has a security advisory), and
    `fast-sha256` hasn't had a release since 2020. The noble and scure
    libraries are independently audited and actively maintained. They're
    also widely used (`@noble/hashes` gets well over 100M weekly downloads),
    and they have no dependencies of their own.
- The package now ships both CommonJS and ESM builds, with an `exports` map.
  The public API is unchanged, including the default export for
  `import standardwebhooks from "standardwebhooks"`. Imports of files inside
  the package (e.g. `standardwebhooks/dist/index.js`) are no longer allowed:
  import from `standardwebhooks`.
- Asymmetric signatures now work in esbuild ESM bundles for Node, which 1.4.1
  only fixed for symmetric signatures. (#398)
- Bundlers now leave ed25519 out for apps that only use `Webhook`. A
  `Webhook`-only esbuild bundle went from 13.7 kB to 5.5 kB gzipped.
- Asymmetric signatures are now verified with strict RFC 8032 rules:
  signatures and public keys must be canonically encoded, and small-order
  public keys are rejected. This fixes the signature malleability in
  `@stablelib/ed25519` 1.x (GHSA-x3ff-w252-2g7j). Signatures from any
  standard ed25519 signer (e.g. a KMS, OpenSSL, Go or libsodium) verify as
  before.
- base64 decoding is now strict: encodings with non-zero padding bits or stray
  trailing characters are rejected.
- Surrounding whitespace is now trimmed from secrets and keys (`whsec_...`,
  `whpk_...`, `whsk_...`), e.g. a trailing newline when they're read from a
  file.
- The build now targets ES2022 (Node 16.11+ and current browsers) instead of
  ES6.

## 1.4.1

### JavaScript

- Fix esbuild ESM bundles for Node crashing at load with `Dynamic require of
  "crypto" is not supported`. `@stablelib/ed25519` is now loaded on first use
  of asymmetric signatures, rather than when the package loads. Asymmetric
  signatures still don't work in such bundles. (#398)

## 1.4.0

### Specification

- New asymmetric signature scheme, `v2a`, replacing `v1a` (now deprecated).
  (#372)
  - The signature is pure ed25519 over the SHA-256 hash of the signed
    content, instead of over the full content. This lets the private key be
    held in a KMS or an HSM, most of which limit the size of the message they
    sign (e.g. AWS KMS caps it at 4096 bytes).
  - The signed content now includes a producer-assigned endpoint ID:
    `endpoint_id.msg_id.timestamp.payload`. Key pairs can therefore be shared
    across endpoints without a webhook sent to one endpoint being replayable
    to another. Using one key pair per environment is recommended.
- [Webhook endpoint verification](spec/extensions/endpoint-verification.md):
  for asymmetric keys, the endpoint key is now the public key followed by `.`
  and the endpoint ID, and the response is prefixed with `v2a` instead of
  `v1a`. (#372)

### All libraries

- Added support for asymmetric (`v2a`) signatures. (#372)
  - `WebhookAsymmetric` (`StandardWebhooks.Asymmetric` in Elixir) is created
    with the endpoint ID and a list of trusted public keys (`whpk_...`).
    `verify` accepts a webhook signed by any of the keys, so consumers rotate
    keys by adding the new one to the list.
  - It also responds to endpoint verification (using the first key), and
    verifies the response for producers (accepting any of the keys).
  - Producers that hold the private key in a KMS or an HSM can build the hash
    to sign and format the resulting signature and public key with the
    helpers on `WebhookAsymmetric`. Producers that hold the private key
    themselves (`whsk_...`) can use `WebhookAsymmetricSigner`
    (`StandardWebhooks.AsymmetricSigner` in Elixir).
  - See each library's README for usage.

### C#

- Added span overloads, `Verify(ReadOnlySpan<char>, Func<string?, string?>)`
  and `Sign(ReadOnlySpan<char>, DateTimeOffset, ReadOnlySpan<char>)`, which
  don't copy the payload. The headers provider is called with each header
  name, so e.g. `headers.Get` can be passed. `Verify` and `Sign` now use a
  small, fixed amount of memory regardless of the payload size, including
  through the existing `string` overloads, which forward to the new ones. (#393)
- New dependencies: `BouncyCastle.Cryptography` (for asymmetric signatures,
  #372) and `System.Memory` (for the span types, #393).

### Java

- New dependency: `bcprov-jdk18on`, for asymmetric signatures. (#372)

### JavaScript

- New dependency: `@stablelib/ed25519`, for asymmetric signatures. (#372)

### PHP

- Now requires the `sodium` extension (`ext-sodium`), for asymmetric
  signatures. It's bundled with PHP since 7.2, but some distributions package
  it separately. (#372)

### Python

- Asymmetric signatures require the `cryptography` package, available as the
  optional `asymmetric` extra: `pip install 'standardwebhooks[asymmetric]'`.
  The library still has no required dependencies. (#372)

### Rust

- New dependency: `ed25519-dalek`, for asymmetric signatures. (#372)

## 1.3.0

Starting with this release, all libraries share one version number and are
released together from a single `vX.Y.Z` tag. The changes below are relative
to each library's previous release.

### Specification

- New [extensions](spec/standard-webhooks.md#extensions) section: optional
  additions to the specification. Implementations don't need to support them
  to be compatible, but those that do should follow them exactly.
- New extension: [webhook endpoint verification (WEV)](spec/extensions/endpoint-verification.md).
  A producer sends a random challenge in the `webhook-challenge` header, and the
  endpoint proves it has opted in and holds the correct key by responding with
  a `webhook-challenge-response` header derived from the endpoint's key. (#344)

### All libraries

- Added webhook endpoint verification: a function for consumers to calculate
  the response to a challenge, and one for producers to verify that response.
  See each library's README. (#344)
- Fixed parsing of the `webhook-signature` header in `verify`. Every library
  now compares each space-delimited entry against the full expected versioned
  signature (e.g. `v1,<sig>`) in constant time. Previously, depending on the
  library: a malformed entry made verification fail even when a later
  signature was valid (Python, Ruby, C#, PHP); entries with extra commas such
  as `v1,<sig>,junk` were accepted (JavaScript, Go, Java); or only the last
  signature was checked and its version was ignored (Elixir). (#343)

### C#

Note: we allowed some breaking changes here since it's the first published
release of this library.

- **Breaking:** the package is now named `StandardWebhooks.StandardWebhooks`.
- **Breaking:** removed the unused dependencies on
  `Microsoft.Extensions.Logging.Abstractions`, `Newtonsoft.Json`, `Polly` and
  `System.ComponentModel.Annotations`. Reference them directly if you relied
  on them transitively. (#362)
- The package now targets only `netstandard2.0` instead of `net5.0`. It runs on
  the same runtimes. (#362)
- Empty signing secrets are now rejected with `EmptyWebhookSecretException`.
  (#286)

### Elixir

Note: we allowed some breaking changes here since it's the first published
release of this library.

- **Breaking:** `verify/3` and `sign/4` now take the raw request body (a
  binary) instead of a decoded map, and sign it byte for byte like the other
  libraries. Re-encoding a map often didn't reproduce the bytes that were
  sent, so verification failed. Passing a map now raises `ArgumentError`. The
  README shows how to keep the raw body when using `Plug.Parsers`. (#371)
- Fixed `whsec_`-prefixed secrets being base64-decoded twice, which produced
  wrong signatures. (#342)
- Empty signing secrets are now rejected. (#286)
- Removed the unused `jason` dependency. (#371)
- Fixed the Hex package build and added the license file to the package.
  (#385)

### Go

- Empty signing secrets are now rejected. (#286)

### Java

- Added the license file to the package. (#341)
- Updated the Maven publishing plugin. (#318)

### JavaScript

- `sign` and `verify` now handle binary payloads byte for byte. A `Buffer` or
  `Uint8Array` is signed as is, so bodies that aren't valid UTF-8 (gzip,
  protobuf, ...) verify correctly. Before, `Buffer` payloads were decoded as
  UTF-8 first, which corrupted them, and `Uint8Array` was rejected. (#348)

### PHP

- Empty signing secrets are now rejected with `EmptyWebhookSecretException`.
  (#286)
- Fixed `Webhook::fromRaw()`, which always threw after the empty secret check
  was added. (#354)

### Python

- **Breaking:** dropped support for Python 3.9. (#355)
- `sign` and `verify` now accept `bytes`, `bytearray` and byte `memoryview`
  payloads and sign them byte for byte. Before, `verify` raised
  `UnicodeDecodeError` on bodies that aren't valid UTF-8, and `sign` silently
  produced a wrong signature for `bytes`. (#348)
- Fixed `sign` for timezone-aware `datetime` timestamps that aren't in UTC,
  which produced signatures that never verified. Naive datetimes are still
  treated as UTC. (#334)
- Added the license file and more metadata to the PyPI package. (#302, #303)

### Ruby

- Empty signing secrets are now rejected with `EmptyWebhookSecretError`.
  (#286)

### Rust

- `Webhook` and `WebhookError` now implement `Clone`, `PartialEq` and `Eq`.
  `Webhook`'s `Debug` output redacts the secret. (#241)
- Empty signing secrets are now rejected. (#286)
- Updated the `base64` dependency. (#363)
