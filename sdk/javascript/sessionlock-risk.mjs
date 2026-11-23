/**
 * Minimal Session Risk API client (reference SDK).
 * Server-side only. Never expose the integration key to browsers.
 */
export class SessionRiskClient {
  constructor({ baseUrl, integrationKey, timeoutMs = 5000 }) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.integrationKey = integrationKey;
    this.timeoutMs = timeoutMs;
  }

  async _post(path, sessionReference, payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(this.baseUrl + path, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${this.integrationKey}`,
          "X-Session-Reference": sessionReference,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      let body = {};
      try { body = await res.json(); } catch { body = { error: "non_json_response" }; }
      return { status: res.status, body, state: body?.decision?.state || ({200:"active",401:"revoked",403:"restricted",423:"paused",404:"unknown"}[res.status] || "unknown") };
    } finally {
      clearTimeout(timer);
    }
  }

  baseline(ref, context) { return this._post("/api/integrations/v1/baseline", ref, context); }
  check(ref, context) { return this._post("/api/integrations/v1/check", ref, context); }
  recover(ref, replacement, context) { return this._post("/api/integrations/v1/recover", ref, { ...context, replacement }); }
}
