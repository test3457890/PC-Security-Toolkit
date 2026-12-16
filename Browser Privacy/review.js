"use strict";
const origins = ["http://*/*", "https://*/*"];
const $ = id => document.getElementById(id);
let busy = false, rows = [], allowlist = [], sites = [];
const intervals = [0, 1440, 10080, 43200];
const message = m => { $("status").textContent = m; };
function button(label, fn) {
  const b = document.createElement("button");
  b.textContent = label;
  b.addEventListener("click", () => run(fn));
  return b;
}
async function run(fn) {
  if (busy) return;
  busy = true;
  for (const b of document.querySelectorAll("button")) b.disabled = true;
  try { await fn(); } catch { message("Action unavailable or failed. Check browser permissions and try again."); }
  finally { busy = false; for (const b of document.querySelectorAll("button")) b.disabled = false; }
}
async function prefs() {
  const p = await chrome.storage.local.get(["allowlist", "sites", "interval", "lastPeriodic"]);
  allowlist = Array.isArray(p.allowlist) ? p.allowlist : [];
  sites = Array.isArray(p.sites) ? p.sites.filter(s => PrivacyRules.normalizeSite(s) === s) : [];
  $("sites").replaceChildren();
  for (const site of sites) {
    const li = document.createElement("li");
    li.append(document.createTextNode(site + " "), button("Stop keeping", async () => {
      await chrome.storage.local.set({sites: sites.filter(s => s !== site)}); await prefs(); await refresh();
    }));
    $("sites").append(li);
  }
  $("schedule").value = String(p.interval || 0);
  $("last").textContent = p.lastPeriodic ? (p.lastPeriodic.error ? "Last periodic scan failed." :
    new Date(p.lastPeriodic.at).toLocaleString() + " | " + p.lastPeriodic.counts.review + " review candidates") : "No periodic result yet.";
  $("allowlist").replaceChildren();
  for (const key of allowlist) {
    const li = document.createElement("li");
    let label;
    try { const [,host,path,name] = JSON.parse(key); label = host + " | " + name + " | " + path; } catch { label = "Invalid entry"; }
    li.append(document.createTextNode(label + " "), button("Remove exception", async () => {
      await chrome.storage.local.set({allowlist: allowlist.filter(k => k !== key)}); await prefs(); await refresh();
    }));
    $("allowlist").append(li);
  }
}
function draw() {
  $("rows").replaceChildren();
  const counts = {review: 0, allowed: 0, protected: 0, unknown: 0};
  for (const row of rows) {
    counts[row.category]++;
    if (!["review", "allowed"].includes(row.category)) continue;
    const tr = document.createElement("tr");
    for (const text of [row.domain, row.name, row.path, row.reason]) {
      const td = document.createElement("td"); td.textContent = text; tr.append(td);
    }
    const controls = document.createElement("td");
    if (row.category === "review") controls.append(button("Allow", async () => {
      await chrome.storage.local.set({allowlist: [...new Set([...allowlist, row.key])]});
      await prefs(); await refresh();
    }), button("Keep site", () => keepSite(row.domain)), button("Remove", () => remove(row)));
    tr.append(controls); $("rows").append(tr);
  }
  $("counts").textContent = counts.review + " review | " + counts.allowed + " allowed | " +
    counts.protected + " protected | " + counts.unknown + " unknown / kept";
  for (const b of $("rows").querySelectorAll("button")) b.disabled = busy;
}
async function refresh() {
  rows = [];
  draw();
  if (!await chrome.permissions.contains({origins})) { message("Site access has not been granted."); return; }
  rows = (await PrivacyRules.getAllCookies(chrome.cookies)).map(c => PrivacyRules.summarize(c, allowlist, sites));
  draw(); message("Review complete for the accessible default cookie store. No cookies changed.");
}
async function keepSite(input) {
  const site = PrivacyRules.normalizeSite(input);
  if (!site) { message("Enter a website name such as example.com."); return; }
  await chrome.storage.local.set({sites: [...new Set([...sites, site])]});
  await prefs(); await refresh();
  message("Cookies for " + site + " and its subdomains will be kept.");
}
async function remove(row) {
  if (!confirm("Remove only this suspected tracker? This cannot be undone and may affect a website session.")) return;
  await prefs();
  const details = PrivacyRules.removalDetails(row);
  if (!details) { message("Unsupported cookie path; use browser settings."); return; }
  // The browser may match a different cookie with the same name. Refuse ambiguous matches.
  const current = await chrome.cookies.get(details);
  if (!current || PrivacyRules.identity(current) !== row.key ||
      PrivacyRules.summarize(current, allowlist, sites).category !== "review") {
    message("Cookie changed, is protected, or is ambiguous. Rescan before removing."); return;
  }
  const removed = await chrome.cookies.remove(details);
  await refresh();
  message(removed && !rows.some(c => c.key === row.key) ? "Selected cookie removed." : "Removal could not be verified; the site may have recreated it.");
}
$("scan").addEventListener("click", () => run(async () => {
  // permission request must be initiated by a user gesture
  if (!await chrome.permissions.request({origins})) { message("Permission declined."); return; }
  await prefs(); await refresh();
}));
$("forget").addEventListener("click", () => run(async () => {
  if (!confirm("Stop scheduled review, clear allowlist and revoke website access? This does not delete website cookies.")) return;
  await chrome.storage.local.clear();
  await chrome.alarms.clear("pcst-cookie-review");
  await chrome.permissions.remove({origins});
  await prefs(); rows = []; draw(); message("Preferences cleared; site access revoked.");
}));
$("save").addEventListener("click", () => run(async () => {
  const interval = Number($("schedule").value);
  if (!intervals.includes(interval)) { message("Choose a listed frequency."); return; }
  if (interval && !await chrome.permissions.request({origins})) { message("Permission declined."); return; }
  await chrome.storage.local.set({interval}); if (!interval) await chrome.alarms.clear("pcst-cookie-review");
  else await chrome.alarms.create("pcst-cookie-review", {periodInMinutes: interval});
  await prefs(); message(interval ? "Periodic review enabled." : "Periodic review disabled.");
}));
$("addSite").addEventListener("click", () => run(async () => {
  await keepSite($("site").value); $("site").value = "";
}));
$("clear").addEventListener("click", () => run(async () => {
  await chrome.storage.local.set({allowlist: []}); await prefs(); await refresh();
}));
run(prefs);
