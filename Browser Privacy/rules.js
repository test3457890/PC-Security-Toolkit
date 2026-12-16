// Small, deliberately conservative heuristic set. No cookie values are retained.
(function (root) {
  "use strict";
  const domains = ["doubleclick.net", "google-analytics.com", "scorecardresearch.com"];
  const trackingNames = /^(?:_ga(?:_[A-Z0-9]+)?|_gid|_gat(?:_.+)?|_gcl_au|_fbp|_fbc)$/;
  // Identity of one cookie. The original four-part key is kept for ordinary cookies so existing
  // per-cookie allowlist entries keep working; Firefox first-party isolation (firstPartyDomain)
  // and partitioned cookies (partitionKey) add their isolation key so two copies never collide.
  const isolationOf = c => {
    const fpd = typeof c.firstPartyDomain === "string" && c.firstPartyDomain ? c.firstPartyDomain : "";
    const pk = c.partitionKey && typeof c.partitionKey === "object" && c.partitionKey.topLevelSite ? String(c.partitionKey.topLevelSite) : "";
    return {fpd, pk};
  };
  const identity = c => {
    const {fpd, pk} = isolationOf(c);
    const base = [c.storeId, c.domain, c.path, c.name];
    return JSON.stringify(fpd || pk ? [...base, fpd, pk] : base);
  };
  const inDomain = (host, domain) => host === domain || host.endsWith("." + domain);
  // Registry suffixes under which unrelated people register sites. Keeping one of these would
  // keep cookies for every site below it, so they are refused. This short list is not the full
  // Public Suffix List; anything not on it still needs at least one label before the suffix.
  const sharedSuffixes = new Set([
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "net.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in", "gov.in",
    "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "com.mx", "com.ar", "com.tr",
    "co.za", "org.za", "com.sg", "com.hk", "com.tw", "co.il", "co.id", "com.my", "com.ph",
    "github.io", "gitlab.io", "pages.dev", "netlify.app", "vercel.app", "herokuapp.com",
    "blogspot.com", "azurewebsites.net", "cloudfront.net", "appspot.com", "web.app",
    "firebaseapp.com", "s3.amazonaws.com", "workers.dev", "glitch.me", "repl.co"]);
  // A site entry is a bare lowercase hostname such as "example.com"; it covers subdomains.
  function normalizeSite(input) {
    let host = String(input || "").trim().toLowerCase();
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) {
      let url;
      try { url = new URL(host); } catch { return null; }
      if (!/^https?:$/.test(url.protocol) || url.username || url.password) return null;
      host = url.hostname;
    } else if (/[\/@:?#\\]/.test(host)) return null;
    host = host.replace(/^\.+/, "").replace(/\.+$/, "");
    if (host.length > 253 || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host)) return null;
    const labels = host.split(".");
    if (labels.some(l => l.length > 63 || l.startsWith("-") || l.endsWith("-"))) return null;
    const tld = labels[labels.length - 1];
    if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) return null; // no IP addresses or numeric TLDs
    if (labels.some(l => l.startsWith("xn--") ? !/^xn--[a-z0-9-]+$/.test(l) : /^..--/.test(l))) return null;
    if (sharedSuffixes.has(host)) return null;
    return host;
  }
  // Names commonly used for sign-in, session or anti-forgery state across popular frameworks.
  const authName = new RegExp("(?:auth|sess|token|login|logged|signin|sign_in|remember|jwt|csrf|xsrf|account|" +
    "credential|identity|oauth|saml|sso|^sid$|sid$|^[a-z]{0,3}sid$|^__host-|^__secure-|" +
    "^phpsessid$|^jsessionid$|^asp\\.net_sessionid$|^\\.aspnetcore\\.|^connect\\.sid$|" +
    "^wordpress_logged_in|^wp-settings|^_session_id$|^laravel_session$|^ci_session$|" +
    "^cf_clearance$|^__cf_bm$|^li_at$|^c_user$|^xs$|^datr$|^sb$|^dpr$|^_shopify_s|^secure_customer_sig$)", "i");
  function summarize(c, allowed = [], sites = []) {
    const host = c.domain.replace(/^\./, "").toLowerCase();
    const metadata = {storeId: c.storeId, domain: c.domain, path: c.path, name: c.name,
      secure: c.secure, httpOnly: c.httpOnly, session: c.session,
      partitioned: Boolean(isolationOf(c).pk || isolationOf(c).fpd), key: identity(c)};
    // Keep Firefox's isolation key, even when empty: get/remove need it with isolation on.
    if (typeof c.firstPartyDomain === "string") metadata.firstPartyDomain = c.firstPartyDomain;
    // Protect session, HttpOnly, SameSite=Strict, isolated and sign-in cookies; unknown cookies default to keep.
    if (metadata.partitioned) {
      return {...metadata, category: "protected", reason: "Isolated to one site (partitioned or first-party isolated); it cannot follow you across sites"};
    }
    if (c.session || c.httpOnly || c.sameSite === "strict" || authName.test(String(c.name))) {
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
    const details = {url: url.href, name: c.name, storeId: c.storeId};
    // Firefox requires the isolation key when first-party isolation is on.
    if (typeof c.firstPartyDomain === "string") details.firstPartyDomain = c.firstPartyDomain;
    return details;
  }
  // Query for every cookie in the default store. Firefox with privacy.firstparty.isolate
  // rejects getAll() unless firstPartyDomain is given; null means "all first parties".
  // Chromium rejects the unknown key, so fall back to the plain query there.
  async function getAllCookies(api) {
    try { return await api.getAll({firstPartyDomain: null}); }
    catch { return await api.getAll({}); }
  }
  const rules = {summarize, removalDetails, identity, normalizeSite, getAllCookies};
  if (typeof module !== "undefined") module.exports = rules;
  else root.PrivacyRules = rules;
})(globalThis);
