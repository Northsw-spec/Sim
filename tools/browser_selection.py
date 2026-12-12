"""Environment-aware selection for real Chrome, Chromium or Firefox E2E.

The first installed and launchable browser is used. This module deliberately
does not import Playwright so source-only tests can validate fallback selection.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

SUPPORTED_BROWSERS = ("chrome", "chromium", "firefox")
SYSTEM_EXECUTABLES = {
    "chrome": ("google-chrome", "google-chrome-stable"),
    "chromium": ("chromium", "chromium-browser"),
    "firefox": ("firefox",),
}


@dataclass(frozen=True)
class BrowserCandidate:
    name: str
    engine: str
    executable: str


def detect_supported_browsers(
    requested: str = "auto",
    *,
    which: Callable[[str], str | None] = shutil.which,
    is_file: Callable[[str], bool] = lambda value: Path(value).is_file(),
    packaged: Mapping[str, str] | None = None,
) -> list[BrowserCandidate]:
    """Report only installed binaries, including bundled Playwright runtimes.

    Explicit browser requests never silently run a different browser. Automatic
    selection can fall back if an installed binary cannot be launched.
    """
    if requested not in (*SUPPORTED_BROWSERS, "auto"):
        raise ValueError("unsupported browser selection")
    names = SUPPORTED_BROWSERS if requested == "auto" else (requested,)
    found: list[BrowserCandidate] = []
    used_paths: set[str] = set()
    for name in names:
        engine = "firefox" if name == "firefox" else "chromium"
        for binary in SYSTEM_EXECUTABLES[name]:
            path = which(binary)
            if path and path not in used_paths:
                found.append(BrowserCandidate(name, engine, path))
                used_paths.add(path)
        # Playwright's own browser downloads are also Chromium or Firefox.
        if name != "chrome" and packaged:
            path = packaged.get(name)
            if path and is_file(path) and path not in used_paths:
                found.append(BrowserCandidate(name, engine, path))
                used_paths.add(path)
    return found

