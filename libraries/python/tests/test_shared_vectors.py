"""Run the same fixed-clock examples as the other reference implementations."""

from __future__ import annotations

import json
from datetime import datetime, tzinfo
from pathlib import Path
from typing import Any, Union

import pytest

from standardwebhooks import webhooks
from standardwebhooks.webhooks import Webhook, WebhookAsymmetric, WebhookVerificationError

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "spec/test-vectors/vectors.json").read_text(encoding="utf-8")
)
assert VECTORS["schema_version"] == 1


def verifier(vector: dict[str, Any]) -> Union[Webhook, WebhookAsymmetric]:
    config = vector["verifier"]
    if vector["scheme"] == "v1":
        return Webhook(config["secret"])
    if vector["scheme"] == "v2a":
        return WebhookAsymmetric(config["endpoint_id"], config["public_keys"])
    raise AssertionError(f"Unknown signature scheme: {vector['scheme']}")


@pytest.fixture
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> FixedDatetime:
            return cls.fromtimestamp(VECTORS["now"], tz=tz)

    monkeypatch.setattr(webhooks, "datetime", FixedDatetime)


@pytest.mark.parametrize("vector", VECTORS["cases"], ids=[case["id"] for case in VECTORS["cases"]])
def test_shared_signature(vector: dict[str, Any], fixed_clock: None) -> None:
    wh = verifier(vector)
    assert vector["expect"] in ("accept", "reject")
    if vector["expect"] == "reject":
        with pytest.raises(WebhookVerificationError):
            wh.verify(vector["body"], vector["headers"], json_parse=False)
    else:
        wh.verify(vector["body"], vector["headers"], json_parse=False)


@pytest.mark.parametrize("vector", VECTORS["challenges"], ids=[case["id"] for case in VECTORS["challenges"]])
def test_shared_challenge(vector: dict[str, Any]) -> None:
    assert verifier(vector).endpoint_verification_response(vector["challenge"]) == vector["response"]
