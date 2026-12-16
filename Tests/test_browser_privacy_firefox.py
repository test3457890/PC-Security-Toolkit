"""Real Firefox test of the Browser Privacy extension with first-party isolation on.

Uses a throwaway Firefox profile, a temporary add-on install and only synthetic cookies on
the reserved .test domain. No website is contacted. Skipped unless Selenium, Firefox and
geckodriver are available (GitHub-hosted Ubuntu runners have Firefox and geckodriver).

The fixture copy moves the optional host permissions into host_permissions and asks Firefox
to grant them at install, so no native permission prompt appears. The real prompt is not
exercised here; see Docs/Integration Test Report.md.
"""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXTENSION_ID = "browser-privacy@pc-security-toolkit.invalid"
UUID = "2f0e6c1a-5b7d-4d6e-9a1b-7c3e5f9d0a42"

try:
    from selenium import webdriver
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service
except ImportError:  # pragma: no cover - optional dependency
    webdriver = None


def _binary(name, env):
    return os.environ.get(env) or shutil.which(name)


@unittest.skipUnless(webdriver and _binary("firefox", "PCST_FIREFOX") and _binary("geckodriver", "PCST_GECKODRIVER"),
                     "Selenium, Firefox and geckodriver are required")
class FirefoxFirstPartyIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="pcst-firefox-")
        source = ROOT / "Browser Privacy"
        manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
        manifest["host_permissions"] = manifest.pop("optional_host_permissions")
        cls.xpi = Path(cls.temp.name) / "fixture.xpi"
        with zipfile.ZipFile(cls.xpi, "w") as z:
            for item in source.iterdir():
                if item.name != "manifest.json":
                    z.write(item, item.name)
            z.writestr("manifest.json", json.dumps(manifest))
        options = Options()
        options.add_argument("-headless")
        # Marionette may not navigate to moz-extension:// pages; the tab is opened from the
        # browser chrome instead, which needs system access for this test profile only.
        options.binary_location = _binary("firefox", "PCST_FIREFOX")
        options.set_preference("privacy.firstparty.isolate", True)
        options.set_preference("extensions.webextensions.uuids", json.dumps({EXTENSION_ID: UUID}))
        options.set_preference("extensions.originControls.grantByDefault", True)
        service = Service(executable_path=_binary("geckodriver", "PCST_GECKODRIVER"), service_args=["--allow-system-access"])
        cls.driver = webdriver.Firefox(options=options, service=service)
        cls.driver.set_script_timeout(30)
        cls.driver.install_addon(str(cls.xpi), temporary=True)
        before = set(cls.driver.window_handles)
        with cls.driver.context(cls.driver.CONTEXT_CHROME):
            cls.driver.execute_script(
                "gBrowser.selectedTab = gBrowser.addTab(arguments[0], "
                "{triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal()});",
                f"moz-extension://{UUID}/review.html")
        new = [h for h in cls.driver.window_handles if h not in before]
        cls.driver.switch_to.window(new[0])
        for _ in range(100):
            if cls.driver.execute_script("return typeof refresh === 'function' && document.readyState === 'complete'"):
                break
            import time; time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.driver.quit()
        finally:
            cls.temp.cleanup()

    def run_async(self, body):
        script = "const done = arguments[arguments.length - 1];" \
                 "(async () => {" + body + "})().then(r => done({ok: true, r}), e => done({ok: false, e: String(e)}));"
        result = self.driver.execute_async_script(script)
        self.assertTrue(result["ok"], result.get("e"))
        return result["r"]

    # Top-level `let` bindings of the page are not visible to WebDriver scripts, so the review
    # row is rebuilt with the page's own rules module.
    REVIEW_ROW = ("(await PrivacyRules.getAllCookies(browser.cookies))"
                  ".map(c => PrivacyRules.summarize(c, [], [])).find(r => r.category === 'review')")

    def counts(self):
        return self.driver.find_element("id", "counts").text

    def test_first_party_isolated_review(self):
        granted = self.run_async("return await browser.permissions.contains({origins: ['https://*/*', 'http://*/*']});")
        self.assertTrue(granted, "Fixture host permission was not granted at install")
        # Regression: the pre-fix query fails outright with first-party isolation on.
        legacy = self.run_async("try { await browser.cookies.getAll({}); return 'listed'; } catch (e) { return 'rejected'; }")
        self.assertEqual(legacy, "rejected")
        self.run_async("""
            const exp = Math.floor(Date.now() / 1000) + 86400;
            const base = {url: 'https://example.test/', path: '/', secure: true, expirationDate: exp};
            await browser.cookies.set({...base, name: '_ga', value: 'SYNTHETIC_TRACKER', firstPartyDomain: ''});
            await browser.cookies.set({...base, name: '_gid', value: 'SYNTHETIC_ISOLATED', firstPartyDomain: 'example.test'});
            await browser.cookies.set({...base, name: 'SID', value: 'SYNTHETIC_AUTH', httpOnly: true, firstPartyDomain: ''});
            await browser.cookies.set({...base, name: 'preference', value: 'SYNTHETIC_PREF', firstPartyDomain: ''});
            return true;""")
        self.run_async("await prefs(); await refresh(); return true;")
        self.assertRegex(self.counts(), r"1 review \| 0 allowed \| 2 protected \| 1 unknown")
        self.assertNotIn("SYNTHETIC_", self.driver.find_element("tag name", "body").text)
        # Per-cookie allowlist and site keep still work under isolation.
        self.run_async("await chrome.storage.local.set({allowlist: [" + self.REVIEW_ROW + ".key]}); await prefs(); await refresh(); return true;")
        self.assertRegex(self.counts(), r"0 review \| 1 allowed")
        self.run_async("await chrome.storage.local.set({allowlist: []}); await prefs(); await keepSite('co.uk'); return true;")
        self.assertIn("Enter a website name", self.driver.find_element("id", "status").text)
        self.run_async("await keepSite('example.test'); return true;")
        self.assertRegex(self.counts(), r"0 review \| 2 allowed \| 2 protected \| 0 unknown")
        self.run_async("await chrome.storage.local.set({sites: []}); await prefs(); await refresh(); return true;")
        # Remove the one review cookie; isolated and protected copies must survive.
        self.run_async("window.confirm = () => true; await remove(" + self.REVIEW_ROW + "); return true;")
        self.assertEqual(self.driver.find_element("id", "status").text, "Selected cookie removed.")
        left = self.run_async("return (await browser.cookies.getAll({firstPartyDomain: null})).map(c => c.name + '|' + c.firstPartyDomain).sort();")
        self.assertEqual(left, ["SID|", "_gid|example.test", "preference|"])
        # The periodic review counts without removing anything.
        self.run_async("await browser.cookies.set({url: 'https://example.test/', name: '_ga', value: 'SYNTHETIC_TRACKER', secure: true, firstPartyDomain: '', expirationDate: Math.floor(Date.now() / 1000) + 86400}); return true;")
        bg = self.run_async("""
            const page = await browser.runtime.getBackgroundPage();
            await browser.storage.local.set({interval: 43200});
            await page.periodicScan();
            return (await browser.storage.local.get('lastPeriodic')).lastPeriodic;""")
        self.assertNotIn("error", bg)
        self.assertEqual(bg["counts"]["review"], 1)
        self.assertEqual(len(self.run_async("return await browser.cookies.getAll({firstPartyDomain: null});")), 4)
        self.run_async("await browser.storage.local.clear(); await browser.alarms.clearAll(); return true;")


@unittest.skipUnless(webdriver and _binary("firefox", "PCST_FIREFOX") and _binary("geckodriver", "PCST_GECKODRIVER"),
                     "Selenium, Firefox and geckodriver are required")
class FirefoxNativePermissionPromptTests(unittest.TestCase):
    """The release manifest, unmodified: site access is requested through Firefox's own prompt."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pcst-firefox-prompt-")
        source = ROOT / "Browser Privacy"
        self.xpi = Path(self.temp.name) / "release.xpi"
        with zipfile.ZipFile(self.xpi, "w") as z:
            for item in source.iterdir():
                z.write(item, item.name)
        options = Options()
        options.add_argument("-headless")
        options.binary_location = _binary("firefox", "PCST_FIREFOX")
        options.set_preference("extensions.webextensions.uuids", json.dumps({EXTENSION_ID: UUID}))
        service = Service(executable_path=_binary("geckodriver", "PCST_GECKODRIVER"), service_args=["--allow-system-access"])
        self.driver = webdriver.Firefox(options=options, service=service)
        self.driver.set_script_timeout(30)
        self.driver.install_addon(str(self.xpi), temporary=True)
        before = set(self.driver.window_handles)
        with self.driver.context(self.driver.CONTEXT_CHROME):
            self.driver.execute_script(
                "gBrowser.selectedTab = gBrowser.addTab(arguments[0], "
                "{triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal()});",
                f"moz-extension://{UUID}/review.html")
        self.driver.switch_to.window([h for h in self.driver.window_handles if h not in before][0])
        import time
        for _ in range(100):
            if self.driver.execute_script("return typeof refresh === 'function' && document.readyState === 'complete'"):
                break
            time.sleep(0.1)

    def tearDown(self):
        try:
            self.driver.quit()
        finally:
            self.temp.cleanup()

    def granted(self):
        return self.driver.execute_async_script(
            "const d = arguments[0]; browser.permissions.contains({origins: ['http://*/*', 'https://*/*']}).then(d, () => d(null));")

    def answer_prompt(self, accept):
        import time
        script = """
            const n = PopupNotifications.getNotification('addon-webext-permissions');
            if (!n) return 'none';
            const panel = PopupNotifications.panel;
            const el = panel.querySelector('popupnotification');
            if (!el) return 'no-element';
            (arguments[0] ? el.button : el.secondaryButton).click();
            return 'clicked';"""
        with self.driver.context(self.driver.CONTEXT_CHROME):
            for _ in range(100):
                state = self.driver.execute_script(script, accept)
                if state == "clicked":
                    return
                time.sleep(0.1)
        self.fail("Firefox did not show its native site-access prompt (last state: %s)" % state)

    def status(self):
        return self.driver.find_element("id", "status").text

    def test_no_access_until_user_answers_native_prompt(self):
        import time
        self.assertFalse(self.granted(), "Release manifest must not have site access at install")
        # A real click (user gesture) on "Scan" opens Firefox's own prompt; decline it.
        self.driver.find_element("id", "scan").click()
        self.answer_prompt(accept=False)
        for _ in range(50):
            if self.status() == "Permission declined.":
                break
            time.sleep(0.1)
        self.assertEqual(self.status(), "Permission declined.")
        self.assertFalse(self.granted())
        # Accept on the second attempt; the review then runs.
        self.driver.find_element("id", "scan").click()
        self.answer_prompt(accept=True)
        for _ in range(50):
            if "Review complete" in self.status():
                break
            time.sleep(0.1)
        self.assertIn("Review complete", self.status())
        self.assertTrue(self.granted())
        # "Forget" revokes the access again.
        self.driver.execute_script("window.confirm = () => true;")
        self.driver.find_element("id", "forget").click()
        for _ in range(50):
            if "site access revoked" in self.status():
                break
            time.sleep(0.1)
        self.assertFalse(self.granted())


if __name__ == "__main__":
    unittest.main()
