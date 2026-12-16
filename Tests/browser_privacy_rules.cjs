const assert = require("node:assert/strict");
const {summarize, identity, removalDetails, normalizeSite, getAllCookies} = require("../Browser Privacy/rules.js");
const fixture = {domain: ".google.com", name: "_ga", path: "/", storeId: "0", secure: true,
  httpOnly: false, session: false, value: "secret-value"};
const tracker = summarize(fixture);
assert.equal(tracker.category, "review");
assert.ok(!JSON.stringify(tracker).includes("secret-value"));
assert.equal(summarize({...fixture, name: "SID"}).category, "protected");
assert.equal(summarize({...fixture, name: "__Secure-1PSID"}).category, "protected");
assert.equal(summarize({...fixture, name: "other"}).category, "unknown");
assert.equal(summarize({...fixture, httpOnly: true}).category, "protected");
assert.equal(summarize({...fixture, session: true}).category, "protected");
assert.equal(summarize({...fixture, partitionKey: {topLevelSite: "https://example.com"}}).category, "protected");
const key = identity(fixture);
assert.equal(summarize(fixture, [key]).category, "allowed");
assert.equal(summarize({...fixture, path: "/other"}, [key]).category, "review");
assert.equal(summarize({...fixture, storeId: "1"}, [key]).category, "review");
assert.equal(summarize({...fixture, domain: ".google.com", name: "_ga_ABC123"}).category, "review");
assert.equal(summarize({...fixture, domain: ".doubleclick.net", name: "abc"}).category, "review");
assert.equal(summarize({...fixture, domain: ".notdoubleclick.net", name: "abc"}).category, "unknown");
assert.equal(summarize({...fixture, domain: "doubleclick.net.evil.test", name: "abc"}).category, "unknown");
assert.deepEqual(removalDetails(tracker), {url: "https://google.com/", name: "_ga", storeId: "0"});
for (const path of ["/a?x", "/a#x", "/a/../b", "/x\\y", "/foo bar"]) assert.equal(removalDetails({...tracker, path}), null);
assert.equal(removalDetails({...tracker, domain: "attacker.com@other.com"}), null);
// Site-level "keep me signed in" allowlist.
assert.equal(normalizeSite("Example.COM"), "example.com");
assert.equal(normalizeSite("https://www.example.com/path?q"), "www.example.com");
assert.equal(normalizeSite(".example.com."), "example.com");
for (const bad of ["", "localhost", "exa mple.com", "javascript:alert(1)", "a..b", "*.example.com", "x".repeat(300) + ".com"])
  assert.equal(normalizeSite(bad), null, bad);
assert.equal(summarize(fixture, [], ["google.com"]).category, "allowed");
assert.equal(summarize({...fixture, domain: ".mail.google.com"}, [], ["google.com"]).category, "allowed");
assert.equal(summarize(fixture, [], ["notgoogle.com"]).category, "review");
assert.equal(summarize({...fixture, domain: ".google.com.evil.test"}, [], ["google.com"]).category, "review");
assert.equal(summarize({...fixture, name: "SID"}, [], ["google.com"]).category, "protected", "protection wins over allowlist");
// Stricter website names.
for (const bad of ["co.uk", "github.io", "com.au", "192.168.1.1", "1.2.3.4", "-bad.com", "bad-.com", "ex--ample.com",
  "user@example.com", "https://user:pw@example.com/", "ftp://example.com", "example.com/path", "example.com:8080",
  "a".repeat(64) + ".com", "example.123", "xn--.com", "file:///C:/x"])
  assert.equal(normalizeSite(bad), null, bad);
for (const [good, out] of [["bbc.co.uk", "bbc.co.uk"], ["me.github.io", "me.github.io"], ["xn--bcher-kva.example", "xn--bcher-kva.example"],
  ["http://Example.org:8443/a", "example.org"], ["sub-domain.example.com", "sub-domain.example.com"]])
  assert.equal(normalizeSite(good), out, good);
// Stronger sign-in cookie protection across common frameworks.
for (const name of ["PHPSESSID", "JSESSIONID", "ASP.NET_SessionId", ".AspNetCore.Cookies", "connect.sid", "laravel_session",
  "wordpress_logged_in_abc", "csrftoken", "XSRF-TOKEN", "remember_user_token", "__Host-next-auth.csrf-token",
  "__Secure-3PAPISID", "HSID", "SSID", "APISID", "SAPISID", "li_at", "c_user", "_shopify_s", "jwt", "oauth_state"])
  assert.equal(summarize({...fixture, name}).category, "protected", name);
assert.equal(summarize({...fixture, name: "prefs", sameSite: "strict"}).category, "protected", "SameSite=Strict is sign-in-like");
assert.equal(summarize({...fixture, name: "_ga", sameSite: "lax"}).category, "review", "trackers still found");
// Firefox first-party isolation: isolated copies are protected, keyed separately, and removal carries the key.
const fpi = {...fixture, firstPartyDomain: "example.com"};
assert.equal(summarize(fpi).category, "protected");
assert.match(summarize(fpi).reason, /Isolated/);
assert.notEqual(identity(fpi), identity(fixture));
assert.equal(identity({...fixture, firstPartyDomain: ""}), identity(fixture), "empty FPI key keeps legacy allowlist key");
assert.equal(identity(fixture), JSON.stringify(["0", ".google.com", "/", "_ga"]), "legacy allowlist format preserved");
assert.equal(summarize({...fixture, firstPartyDomain: ""}, [identity(fixture)]).category, "allowed", "existing per-cookie allowlist still honoured");
assert.deepEqual({...removalDetails({...tracker, firstPartyDomain: ""})}, {url: "https://google.com/", name: "_ga", storeId: "0", firstPartyDomain: ""});
assert.equal(removalDetails(summarize({...fixture, firstPartyDomain: ""})).firstPartyDomain, "", "summarized row keeps empty isolation key for removal");
assert.equal("firstPartyDomain" in removalDetails(summarize(fixture)), false, "Chromium rows carry no Firefox-only key");
assert.notEqual(identity({...fixture, partitionKey: {topLevelSite: "https://a.test"}}), identity({...fixture, partitionKey: {topLevelSite: "https://b.test"}}));
// getAllCookies: Firefox form first, Chromium fallback when the key is rejected.
(async () => {
  const seen = [];
  const firefox = {async getAll(q) { seen.push(JSON.stringify(q)); return [fpi]; }};
  assert.equal((await getAllCookies(firefox)).length, 1);
  assert.equal(seen[0], JSON.stringify({firstPartyDomain: null}));
  const chromium = {getAll(q) { if ("firstPartyDomain" in q) throw new TypeError("Unexpected property"); return Promise.resolve([fixture]); }};
  assert.equal((await getAllCookies(chromium))[0].name, "_ga");
  const chromiumAsync = {async getAll(q) { if ("firstPartyDomain" in q) throw new Error("Unexpected property"); return [fixture]; }};
  assert.equal((await getAllCookies(chromiumAsync))[0].name, "_ga");
  console.log("Browser privacy fixture checks passed");
})().catch(e => { console.error(e); process.exit(1); });
