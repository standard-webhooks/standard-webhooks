import { Webhook, WebhookVerificationError } from "standardwebhooks";

export interface Env {
  WEBHOOK_SECRET: string;
}

/** A webhook receiver: verifies the request and echoes the parsed payload back. */
export default {
  async fetch(request, env): Promise<Response> {
    const wh = new Webhook(env.WEBHOOK_SECRET);
    const body = new Uint8Array(await request.arrayBuffer());
    try {
      const payload = wh.verify(body, Object.fromEntries(request.headers));
      return Response.json({ verified: true, payload });
    } catch (e) {
      if (e instanceof WebhookVerificationError) {
        return Response.json({ verified: false, error: e.message }, { status: 400 });
      }
      throw e;
    }
  },
} satisfies ExportedHandler<Env>;
