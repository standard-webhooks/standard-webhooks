import { exports } from "cloudflare:workers";
import * as sw from "standardwebhooks";
import { describe, expect, it } from "vitest";
import { cases, mldsaCasesForRuntime } from "../shared/cases.mjs";

describe("shared cases inside workerd", () => {
  for (const [name, fn] of Object.entries(cases)) {
    it(name, () => fn(sw));
  }
});

const mldsaCases = await mldsaCasesForRuntime();

describe("shared ML-DSA cases inside workerd", () => {
  for (const [name, fn] of Object.entries(mldsaCases)) {
    it(name, () => fn(sw));
  }
});

describe("worker receiving a webhook", () => {
  const wh = new sw.Webhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
  const body = '{"hello":"world"}';

  function request(signature: string): Request {
    const now = new Date();
    return new Request("https://example.com/webhook", {
      method: "POST",
      body,
      headers: {
        "Webhook-Id": "msg_1",
        "Webhook-Timestamp": Math.floor(now.getTime() / 1000).toString(),
        "Webhook-Signature": signature || wh.sign("msg_1", now, body),
      },
    });
  }

  it("accepts a valid signature", async () => {
    const res = await exports.default.fetch(request(""));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ verified: true, payload: { hello: "world" } });
  });

  it("rejects an invalid signature", async () => {
    const res = await exports.default.fetch(request("v1,AAAA"));
    expect(res.status).toBe(400);
  });
});
