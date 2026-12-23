import * as assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { Webhook, WebhookAsymmetric, WebhookVerificationError } from "./index";

type VerifierVector =
  | { scheme: "v1"; verifier: { secret: string } }
  | { scheme: "v2a"; verifier: { endpoint_id: string; public_keys: string[] } };

type SignatureVector = VerifierVector & {
  id: string;
  body: string;
  headers: Record<string, string>;
  expect: "accept" | "reject";
};

type ChallengeVector = VerifierVector & {
  id: string;
  challenge: string;
  response: string;
};

const vectors: {
  schema_version: number;
  now: number;
  cases: SignatureVector[];
  challenges: ChallengeVector[];
} = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/test-vectors/vectors.json"), "utf8")
);
assert.equal(vectors.schema_version, 1);

function verifier(vector: VerifierVector): Webhook | WebhookAsymmetric {
  if (vector.scheme === "v1") {
    return new Webhook(vector.verifier.secret);
  }
  return new WebhookAsymmetric(vector.verifier.endpoint_id, vector.verifier.public_keys);
}

for (const vector of vectors.cases) {
  test(`shared signature: ${vector.id}`, (t) => {
    t.mock.method(Date, "now", () => vectors.now * 1000);
    const wh = verifier(vector);
    assert.ok(vector.expect === "accept" || vector.expect === "reject");
    const verify = () => wh.verify(vector.body, vector.headers, { jsonParse: false });
    if (vector.expect === "reject") {
      assert.throws(verify, WebhookVerificationError);
    } else {
      assert.doesNotThrow(verify);
    }
  });
}

for (const vector of vectors.challenges) {
  test(`shared challenge: ${vector.id}`, () => {
    assert.equal(
      verifier(vector).endpointVerificationResponse(vector.challenge),
      vector.response
    );
  });
}
