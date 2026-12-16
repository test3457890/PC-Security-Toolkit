// Real, isolated Chromium API smoke test. Only synthetic cookies are created.
// A temporary fixture copy pregrants host permissions to avoid native consent
// dialogs in CI. The release manifest is untouched; real prompt UX needs manual tests.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");
// PCST_BROWSER_EXECUTABLE runs the same checks in a branded Chromium browser (Chrome, Edge,
// Brave). Branded builds may refuse --load-extension; that is reported as NOT TESTED (exit 3),
// never as a pass.
const executable = process.env.PCST_BROWSER_EXECUTABLE || "";
const label = process.env.PCST_BROWSER_LABEL || (executable ? path.basename(executable) : "Playwright Chromium");

(async () => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), "pcst-browser-fixture-"));
  let context;
  try {
    const extension = path.join(temp, "extension");
    await fs.cp(path.join(__dirname, "../Browser Privacy"), extension, {recursive:true});
    const manifestPath = path.join(extension,"manifest.json");
    const manifest = JSON.parse(await fs.readFile(manifestPath,"utf8"));
    manifest.host_permissions = manifest.optional_host_permissions;
    delete manifest.optional_host_permissions;
    await fs.writeFile(manifestPath, JSON.stringify(manifest));
    context = await chromium.launchPersistentContext(path.join(temp,"profile"), {
      ...(executable ? {executablePath: executable} : {channel:"chromium"}), headless:true,
      args:[`--disable-extensions-except=${extension}`,`--load-extension=${extension}`,
            "--disable-features=DisableLoadExtensionCommandLineSwitch"]
    });
    let [worker] = context.serviceWorkers();
    if (!worker) worker = await context.waitForEvent("serviceworker",{timeout:30000}).catch(() => null);
    if (!worker) {
      console.log(`NOT TESTED: ${label} did not load the unpacked fixture extension (branded builds may block --load-extension).`);
      process.exitCode = 3; return;
    }
    const version = context.browser() ? context.browser().version() : (await worker.evaluate(() => navigator.userAgent));
    const extensionId = new URL(worker.url()).host;
    const expires = Math.floor(Date.now()/1000) + 86400;
    await context.addCookies([
      {name:"_ga",value:"SYNTHETIC_TRACKER",domain:"example.test",path:"/",secure:true,expires},
      {name:"SID",value:"SYNTHETIC_AUTH",domain:"example.test",path:"/",secure:true,httpOnly:true,expires},
      {name:"preference",value:"SYNTHETIC_PREFERENCE",domain:"example.test",path:"/",expires},
      {name:"strict_pref",value:"SYNTHETIC_STRICT",domain:"example.test",path:"/",secure:true,sameSite:"Strict",expires}
    ]);
    const page = await context.newPage();
    page.on("dialog", dialog => dialog.accept());
    await page.goto(`chrome-extension://${extensionId}/review.html`);
    // This fixture pregrants host permissions; use the actual review code.
    await page.waitForFunction(() => !document.getElementById("scan").disabled);
    await page.evaluate(() => refresh());
    assert.match(await page.locator("#counts").innerText(), /1 review.*2 protected.*1 unknown/);
    assert(!((await page.locator("body").innerText()).includes("SYNTHETIC_")));
    await page.getByRole("button",{name:"Allow",exact:true}).click();
    await page.waitForFunction(() => document.getElementById("counts").textContent.includes("1 allowed"));
    await page.getByRole("button",{name:"Clear allowlist",exact:true}).click();
    await page.waitForFunction(() => document.getElementById("counts").textContent.includes("1 review"));
    // Shared registry suffixes are refused as "sites".
    await page.locator("#site").fill("co.uk");
    await page.locator("#addSite").click();
    await page.waitForFunction(() => document.getElementById("status").textContent.startsWith("Enter a website name"));
    // Site-level "keep me signed in" entry, then remove it again.
    await page.getByRole("button",{name:"Keep site",exact:true}).click();
    await page.waitForFunction(() => document.getElementById("counts").textContent.includes("0 review"));
    assert.equal((await context.cookies()).length,4,"keeping a site removes nothing");
    await page.getByRole("button",{name:"Stop keeping",exact:true}).click();
    await page.waitForFunction(() => document.getElementById("counts").textContent.includes("1 review"));
    await page.getByRole("button",{name:"Remove",exact:true}).click();
    await page.waitForFunction(() => document.getElementById("status").textContent === "Selected cookie removed.");
    const remaining = await context.cookies();
    assert.deepEqual(remaining.map(c=>c.name).sort(),["SID","preference","strict_pref"]);
    // Actual alarms/storage APIs and service worker review, no waiting 30 days.
    await context.addCookies([{name:"_ga",value:"SYNTHETIC_TRACKER",domain:"example.test",path:"/",secure:true,expires}]);
    await worker.evaluate(async () => {await chrome.storage.local.set({interval:43200}); await ensureSchedule(); await periodicScan();});
    const result = await worker.evaluate(async () => ({alarm:await chrome.alarms.get("pcst-cookie-review"),data:await chrome.storage.local.get(null)}));
    assert.equal(result.alarm.periodInMinutes,43200);
    assert.equal(result.data.lastPeriodic.counts.review,1);
    assert(!JSON.stringify(result.data).includes("SYNTHETIC_"));
    assert.equal((await context.cookies()).length,4,"periodic review must not remove cookies");
    await worker.evaluate(async () => {await chrome.alarms.clear("pcst-cookie-review");await chrome.storage.local.clear();});
    if (executable) { console.log(`PASS: ${label} ${version}: isolated cookie review, Strict/auth protection, site validation, selected removal, allowlist, alarms.`); return; }
    // Render Guest dashboard against a fixture server response, not the host scanner.
    const guest = await context.newPage();
    await guest.setViewportSize({width:390,height:844});
    const dashboard = (await fs.readFile(path.join(__dirname,"../Engine/Guest Dashboard.html"),"utf8")).replace("%%TOOLKIT-TOKEN%%","fixture-token");
    await guest.route("http://guest.test/**", route => {
      const url = new URL(route.request().url());
      if (url.pathname === "/") return route.fulfill({contentType:"text/html",body:dashboard});
      const data = url.pathname === "/api/scan" ? {findings:[],controls:{firewall:null},browserInventory:[
        {browser:"Chrome",profiles:2,cookieStores:1,cacheFolders:3,status:"observed"},
        {browser:"Firefox",profiles:0,cookieStores:0,cacheFolders:0,status:"not_observed"}
      ]} : {ok:true};
      return route.fulfill({contentType:"application/json",body:JSON.stringify(data)});
    });
    await guest.goto("http://guest.test/");
    assert.equal(await guest.locator("#results").isVisible(),false);
    await guest.locator("#permission").check();
    await guest.locator("#scan").click();
    await guest.locator("#results").waitFor({state:"visible"});
    assert.match(await guest.locator("#browsers").innerText(),/Chrome/);
    assert.match(await guest.locator("#browsers").innerText(),/Not observed/);
    assert(await guest.evaluate(()=>document.documentElement.scrollWidth <= window.innerWidth + 1));
    await guest.setViewportSize({width:1280,height:900});
    assert(await guest.evaluate(()=>document.documentElement.scrollWidth <= window.innerWidth + 1));
    console.log("PASS: real Chromium isolated cookie review, selected removal, allowlist, alarms and metadata-only storage; Guest dashboard desktop/mobile smoke test.");
  } finally {
    if (context) await context.close();
    await fs.rm(temp,{force:true,recursive:true});
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
