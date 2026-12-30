"""Generate shared fixtures directly from the specification's signing formulas.

All keys below are public test material. Never use them for real webhooks.
No Standard Webhooks implementation is imported to calculate expected results.
"""

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

NOW = 1_700_000_000
SECRET = bytes(range(32))
OTHER_SECRET = bytes(range(100, 132))
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
OLD_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
ENDPOINT = "ep_conformance"
BODY = '{"type":"contact.created","data":{"id":"example"}}'


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def public_key(key: Ed25519PrivateKey) -> str:
    return "whpk_" + b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def v1(timestamp: int = NOW, body: str = BODY, key: bytes = SECRET) -> str:
    content = f"msg_1.{timestamp}.".encode() + body.encode()
    return "v1," + b64(hmac.new(key, content, hashlib.sha256).digest())


def v2a(
    timestamp: int = NOW,
    body: str = BODY,
    key: Ed25519PrivateKey = KEY,
    endpoint: str = ENDPOINT,
) -> str:
    content = f"{endpoint}.msg_1.{timestamp}.".encode() + body.encode()
    return "v2a," + b64(key.sign(hashlib.sha256(content).digest()))


def challenge_response(endpoint_key: bytes, challenge: str, scheme: str) -> str:
    verification_key = hmac.new(endpoint_key, b"wev-v1", hashlib.sha256).digest()
    signature = hmac.new(verification_key, challenge.encode(), hashlib.sha256).digest()
    return f"{scheme}," + b64(signature)


def build_vectors() -> dict[str, Any]:
    symmetric = {"secret": "whsec_" + b64(SECRET)}
    asymmetric = {"endpoint_id": ENDPOINT, "public_keys": [public_key(KEY)]}
    cases: list[dict[str, Any]] = []

    def case(
        name: str,
        scheme: str,
        signature: str,
        expect: str,
        *,
        timestamp: int = NOW,
        body: str = BODY,
        msg_id: str = "msg_1",
        verifier: dict[str, Any] | None = None,
        missing: str | None = None,
    ) -> None:
        headers = {
            "webhook-id": msg_id,
            "webhook-timestamp": str(timestamp),
            "webhook-signature": signature,
        }
        if missing is not None:
            del headers[missing]
        cases.append(
            {
                "id": f"{scheme}/{name}",
                "scheme": scheme,
                "verifier": verifier or (symmetric if scheme == "v1" else asymmetric),
                "body": body,
                "headers": headers,
                "expect": expect,
            }
        )

    case("valid", "v1", v1(), "accept")
    case("second-of-two-signatures", "v1", f"{v1(key=OTHER_SECRET)} {v1()}", "accept")
    case("next-to-a-v2a-signature", "v1", f"{v2a()} {v1()}", "accept")
    case("other-secret", "v1", v1(key=OTHER_SECRET), "reject")
    case("tampered-body", "v1", v1(), "reject", body=BODY.replace("example", "changed"))
    case("other-message-id", "v1", v1(), "reject", msg_id="msg_2")
    case("four-minutes-old", "v1", v1(NOW - 240), "accept", timestamp=NOW - 240)
    case("six-minutes-old", "v1", v1(NOW - 360), "reject", timestamp=NOW - 360)
    case("six-minutes-ahead", "v1", v1(NOW + 360), "reject", timestamp=NOW + 360)
    case("unknown-version", "v1", v1().replace("v1,", "v3,"), "reject")
    case("no-version-prefix", "v1", v1()[3:], "reject")
    for header in ("webhook-id", "webhook-timestamp", "webhook-signature"):
        case(f"missing-{header}", "v1", v1(), "reject", missing=header)
    unicode_body = '{"name":"Één “klant” 👍"}'
    case("utf8-body", "v1", v1(body=unicode_body), "accept", body=unicode_body)
    case("empty-body", "v1", v1(body=""), "accept", body="")

    case("valid", "v2a", v2a(), "accept")
    case("other-endpoint", "v2a", v2a(endpoint="ep_other"), "reject")
    case(
        "rotated-key",
        "v2a",
        v2a(key=OLD_KEY),
        "accept",
        verifier={"endpoint_id": ENDPOINT, "public_keys": [public_key(KEY), public_key(OLD_KEY)]},
    )
    case("untrusted-key", "v2a", v2a(key=OLD_KEY), "reject")
    case("next-to-a-v1-signature", "v2a", f"{v1()} {v2a()}", "accept")
    case("tampered-body", "v2a", v2a(), "reject", body=BODY.replace("example", "changed"))
    case(
        "signed-without-endpoint-id",
        "v2a",
        "v2a," + b64(KEY.sign(hashlib.sha256(f"msg_1.{NOW}.{BODY}".encode()).digest())),
        "reject",
    )
    case(
        "signed-content-not-hash",
        "v2a",
        "v2a," + b64(KEY.sign(f"{ENDPOINT}.msg_1.{NOW}.{BODY}".encode())),
        "reject",
    )
    case("six-minutes-old", "v2a", v2a(NOW - 360), "reject", timestamp=NOW - 360)
    case("utf8-body", "v2a", v2a(body=unicode_body), "accept", body=unicode_body)

    challenge = b64(bytes(range(128, 160)))
    raw_public_key = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    challenges = [
        {
            "id": "wev/v1",
            "scheme": "v1",
            "verifier": symmetric,
            "challenge": challenge,
            "response": challenge_response(SECRET, challenge, "v1"),
        },
        {
            "id": "wev/v2a",
            "scheme": "v2a",
            "verifier": asymmetric,
            "challenge": challenge,
            "response": challenge_response(raw_public_key + b"." + ENDPOINT.encode(), challenge, "v2a"),
        },
    ]
    return {"schema_version": 1, "now": NOW, "cases": cases, "challenges": challenges}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if the committed fixture differs")
    args = parser.parse_args()
    content = json.dumps(build_vectors(), ensure_ascii=False, indent=2) + "\n"
    output = Path(__file__).with_name("vectors.json")
    if args.check:
        if not output.exists() or output.read_text(encoding="utf-8") != content:
            parser.exit(1, "Shared vectors differ; run spec/test-vectors/generate.py to regenerate them.\n")
    else:
        output.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
