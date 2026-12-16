// Small, deliberately conservative heuristic set. No cookie values are retained.
(function (root) {
  "use strict";
  const domains = ["doubleclick.net", "google-analytics.com", "scorecardresearch.com"];
  const trackingNames = /^(?:_ga(?:_[A-Z0-9]+)?|_gid|_gat(?:_.+)?|_gcl_au|_fbp|_fbc)$/;
  const identity = c => JSON.stringify([c.storeId, c.domain, c.path, c.name]);
  const inDomain = (host, domain) => host === domain || host.endsWith("." + domain);
  // A site entry is a bare lowercase hostname such as "example.com"; it covers subdomains.
  function normalizeSite(input) {
    let host = String(input || "").trim().toLowerCase();
    try { if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) host = new URL(host).hostname; } catch { return null; }
    host = host.replace(/^\.+/, "").replace(/\.+$/, "");
    if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host) || host.length > 253) return null;
    return host;
  }
  function summarize(c, allowed = [], sites = []) {
    const host = c.domain.replace(/^\./, "").toLowerCase();
    const metadata = {storeId: c.storeId, domain: c.domain, path: c.path, name: c.name,
      secure: c.secure, httpOnly: c.httpOnly, session: c.session,
      partitioned: Boolean(c.partitionKey), key: identity(c)};
    // Protect session, HttpOnly and partitioned cookies; unknown cookies default to keep.
    if (metadata.partitioned || c.session || c.httpOnly ||
        /(?:auth|session|token|login|sid$|^__Host-|^__Secure-[12]P)/i.test(c.name)) {
      return {...metadata, category: "protected", reason: "Possible session, authentication or partitioned cookie"};
    }
    if (allowed.includes(metadata.key)) return {...metadata, category: "allowed", reason: "User allowlist"};
    const site = sites.find(s => inDomain(host, s));
    if (site) return {...metadata, category: "allowed", reason: "Kept: you chose to stay signed in to " + site};
    if (trackingNames.test(c.name) || domains.some(d => inDomain(host, d))) {
      return {...metadata, category: "review", reason: "Matches a limited tracking heuristic; not proof of malware"};
    }
    return {...metadata, category: "unknown", reason: "No known match; keep"};
  }
  function removalDetails(c) {
    const host = c.domain.replace(/^\./, "");
    if (!/^[A-Za-z0-9.-]+$/.test(host) || !c.path.startsWith("/") ||
        /[?#\\\x00-\x20]/.test(c.path)) return null;
    const url = new URL((c.secure ? "https://" : "http://") + host + c.path);
    if (url.hostname !== host.toLowerCase() || url.pathname !== c.path) return null;
    return {url: url.href, name: c.name, storeId: c.storeId};
  }
  const rules = {summarize, removalDetails, identity, normalizeSite};
  if (typeof module !== "undefined") module.exports = rules;
  else root.PrivacyRules = rules;
})(globalThis);
