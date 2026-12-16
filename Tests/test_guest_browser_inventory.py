"""Synthetic directory fixtures, no browser data or system settings touched."""
import json
from pathlib import Path
import tempfile
import unittest

from test_guest_boundary import toolkit

class GuestBrowserInventoryTests(unittest.TestCase):
    def test_metadata_only_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            root = home / ".config/google-chrome"
            profile = root / "Default"
            (profile / "Network").mkdir(parents=True)
            (profile / "Network/Cookies").write_text("PRIVATE_COOKIE_VALUE")
            (profile / "Extensions").mkdir()
            (profile / "Cache").mkdir()
            (profile / "Cache/data").write_text("PRIVATE_CACHE_BODY")
            fake = home / "outside"
            fake.mkdir()
            (fake / "Cookies").write_text("PRIVATE_OUTSIDE")
            try:
                (root / "Profile 2").symlink_to(fake, target_is_directory=True)
            except OSError:
                pass
            before = sorted(str(x.relative_to(home)) for x in home.rglob("*"))
            rows = toolkit.browser_inventory(home=home, is_mac=False)
            chrome = next(row for row in rows if row["browser"] == "Chrome")
            self.assertEqual((chrome["profiles"], chrome["cookieStores"], chrome["cacheFolders"]), (1, 1, 1))
            self.assertEqual(chrome["extensionFolders"], 1)
            self.assertNotIn("PRIVATE", json.dumps(rows))
            self.assertNotIn(str(home), json.dumps(rows))
            self.assertEqual(before, sorted(str(x.relative_to(home)) for x in home.rglob("*")))

    def test_mac_cache_separate_from_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            data = home / "Library/Application Support/BraveSoftware/Brave-Browser/Default"
            (data / "Network").mkdir(parents=True)
            (data / "Network/Cookies").touch()
            (home / "Library/Caches/BraveSoftware/Brave-Browser/Default/Cache").mkdir(parents=True)
            brave = next(row for row in toolkit.browser_inventory(home=home, is_mac=True) if row["browser"] == "Brave")
            self.assertEqual((brave["profiles"], brave["cookieStores"], brave["cacheFolders"]), (1, 1, 1))

    def test_absent_not_claimed_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(all(row["status"] == "not_observed" for row in toolkit.browser_inventory(home=tmp, is_mac=False)))
