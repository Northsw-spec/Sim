"""Source-only regression tests for environment-dependent real browser E2E."""
from __future__ import annotations

import unittest

from tools.browser_selection import detect_supported_browsers


class BrowserSelectionTests(unittest.TestCase):
    def candidates(self, available, requested="auto", packaged=None):
        return detect_supported_browsers(
            requested,
            which=lambda binary: available.get(binary),
            is_file=lambda path: path.startswith("/installed/"),
            packaged=packaged or {},
        )

    def test_chromium_is_accepted_when_google_chrome_is_absent(self):
        result = self.candidates({"chromium": "/usr/bin/chromium"})
        self.assertEqual([(item.name, item.engine) for item in result], [("chromium", "chromium")])

    def test_firefox_is_accepted_when_google_chrome_and_chromium_absent(self):
        result = self.candidates({"firefox": "/usr/bin/firefox"})
        self.assertEqual([(item.name, item.engine) for item in result], [("firefox", "firefox")])

    def test_all_three_system_browser_options_are_available(self):
        result = self.candidates({"google-chrome": "/usr/bin/google-chrome",
                                  "chromium": "/usr/bin/chromium",
                                  "firefox": "/usr/bin/firefox"})
        self.assertEqual([item.name for item in result], ["chrome", "chromium", "firefox"])

    def test_explicit_browser_never_substitutes_another_one(self):
        result = self.candidates({"chromium": "/usr/bin/chromium"}, "chrome")
        self.assertEqual(result, [])
        result = self.candidates({"chromium": "/usr/bin/chromium"}, "chromium")
        self.assertEqual(len(result), 1)

    def test_packaged_playwright_fallback_and_no_browser(self):
        result = self.candidates({}, packaged={"chromium": "/installed/chromium",
                                               "firefox": "/missing/firefox"})
        self.assertEqual([item.name for item in result], ["chromium"])
        self.assertEqual(self.candidates({}), [])

    def test_duplicate_system_path_is_only_tried_once(self):
        result = self.candidates({"google-chrome": "/usr/bin/chrome",
                                  "google-chrome-stable": "/usr/bin/chrome"})
        self.assertEqual(len(result), 1)


if __name__ == "__main__":
    unittest.main()

