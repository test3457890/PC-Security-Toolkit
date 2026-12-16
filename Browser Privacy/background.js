"use strict";
// Chromium loads a service worker; Firefox loads rules.js first as a background script.
if (typeof importScripts === "function" && typeof PrivacyRules === "undefined") importScripts("rules.js");
const origins = ["http://*/*", "https://*/*"];
const alarm = "pcst-cookie-review";
async function periodicScan() {
  try {
    const {interval, allowlist = [], sites = []} = await chrome.storage.local.get(["interval", "allowlist", "sites"]);
    if (!interval || !await chrome.permissions.contains({origins})) return;
    const rows = (await PrivacyRules.getAllCookies(chrome.cookies)).map(c => PrivacyRules.summarize(c, allowlist, sites));
    const counts = {review: 0, allowed: 0, protected: 0, unknown: 0};
    for (const row of rows) counts[row.category]++;
    const latest = await chrome.storage.local.get("interval");
    if (latest.interval === interval && await chrome.permissions.contains({origins}))
      await chrome.storage.local.set({lastPeriodic: {at: new Date().toISOString(), counts}});
  } catch {
    await chrome.storage.local.set({lastPeriodic: {at: new Date().toISOString(), error: true}});
  }
}
async function ensureSchedule() {
  const {interval} = await chrome.storage.local.get("interval");
  if (![1440, 10080, 43200].includes(interval) || !await chrome.permissions.contains({origins})) {
    await chrome.alarms.clear(alarm);
    return;
  }
  const existing = await chrome.alarms.get(alarm);
  if (!existing || existing.periodInMinutes !== interval)
    await chrome.alarms.create(alarm, {periodInMinutes: interval});
}
chrome.action.onClicked.addListener(() => chrome.tabs.create({url: chrome.runtime.getURL("review.html")}));
chrome.runtime.onStartup.addListener(() => ensureSchedule().catch(() => {}));
chrome.runtime.onInstalled.addListener(() => ensureSchedule().catch(() => {}));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.interval) ensureSchedule().catch(() => {});
});
chrome.permissions.onRemoved.addListener(() => ensureSchedule().catch(() => {}));
chrome.alarms.onAlarm.addListener(a => { if (a.name === alarm) periodicScan(); });
