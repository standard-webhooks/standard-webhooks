# Shared reference-library test vectors

These examples address [#10](https://github.com/standard-webhooks/standard-webhooks/issues/10): the reference libraries should verify the same inputs against the same expected results. Python, JavaScript, Rust, Ruby and Go load this file as part of their test suites. Other implementations can add loaders incrementally.

`vectors.json` contains:

- `schema_version`: the fixture format version, currently `1`.
- `now`: the fixed current time in whole Unix seconds. Signature tests must use this clock when checking timestamp tolerance; do not regenerate timestamps relative to the real clock.
- `cases`: signature inputs with a unique `id`, `scheme`, constructor configuration in `verifier`, UTF-8 `body`, `headers`, and an `expect` value of `accept` or `reject`.
- `challenges`: endpoint-verification inputs with a constructor configuration, the exact challenge string, and the expected response header value.

The signature cases cover `v1` (HMAC-SHA256), `v2a` (Ed25519 over the content hash), multiple signatures, key rotation, endpoint binding, changed bodies and message IDs, missing headers, UTF-8, and an empty body. Timestamp cases use the reference libraries' default five-minute tolerance, with times clearly inside or outside that window. Endpoint-verification cases follow [the extension's response formula](../extensions/endpoint-verification.md#calculating-the-response).

Signature checks disable JSON parsing. Authentication of an empty body should not depend on whether a library also offers JSON deserialization. Ruby always parses after verification, so its loader substitutes the parser in the scope of each signature example: accepted inputs must reach that step and rejected inputs must not. The existing Ruby tests still exercise real JSON decoding. These vectors do not assert behavior the specification leaves open, such as fractional timestamps, unprefixed secrets, or the deprecated `v1a` scheme. Adding a fixture must not silently decide an open specification question.

## Generating and checking the file

From the repository root, with Python and `cryptography` available:

```sh
python spec/test-vectors/generate.py
python spec/test-vectors/generate.py --check
```

The generator uses Python's `hmac` and `hashlib` plus `cryptography` for Ed25519, directly from the [signature formulas](../standard-webhooks.md#symmetric-signatures). It never uses a Standard Webhooks implementation to calculate expected signatures or challenge responses. It always produces the same file; the keys and signing seeds are deliberately public test material and must never be used for real endpoints.

Each loader reports the failing case ID and requires the expected verification error for rejected cases. A different exception or panic (for example a programming error) must fail the test. Python, JavaScript and Ruby scope their clock replacement to the test; Rust passes the fixture's `now` to `verify_with_timestamp`. Production code is unchanged. Rust reads the fixture at compile time from the repository checkout and uses `serde_json` as a development-only dependency.

Go's loader requires Go 1.25 or newer and uses the standard library's `testing/synctest` virtual clock. It exercises the regular `Verify` API, including timestamp tolerance. Because the module retains Go 1.21's timer defaults, the signature test temporarily sets `GODEBUG=asynctimerchan=0`, preserving other settings and restoring the environment afterward. The `go1.25` build constraint excludes the loader on older toolchains; the module's Go 1.21 minimum and production code remain unchanged.

Changes in this directory trigger Python, JavaScript, Rust, Ruby and Go CI so a fixture-only change is checked by all five implementations. Go CI retains its existing minimum-version job and adds a Go 1.25 job for these vectors. Ruby CI runs RSpec as well as building the gem. Python CI also checks that the committed JSON matches the generator.
