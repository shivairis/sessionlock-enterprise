/** Reference Express guard for Session Risk API. */
export function sessionRiskGuard({ client, contextFromRequest, cookie = "app_session" }) {
  return async (req, res, next) => {
    const ref = req.cookies?.[cookie];
    if (!ref) return res.status(401).json({ error: "sign_in_required" });
    try {
      const context = await contextFromRequest(req);
      const decision = await client.check(ref, context);
      if (decision.status === 200) { req.sessionRisk = decision; return next(); }
      if (decision.status === 403) return res.status(403).json({ error: "verification_required" });
      if (decision.status === 423) return res.status(423).json({ error: "access_paused" });
      return res.status(401).json({ error: "sign_in_required" });
    } catch (e) {
      return res.status(503).json({ error: "risk_engine_unavailable" }); // fail closed
    }
  };
}
