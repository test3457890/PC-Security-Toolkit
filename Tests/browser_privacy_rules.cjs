const assert = require("node:assert/strict");
const {summarize, identity, removalDetails, normalizeSite} = require("../Browser Privacy/rules.js");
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
console.log("Browser privacy fixture checks passed");
