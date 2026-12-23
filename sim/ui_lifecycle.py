"""Authenticated, bounded browser-tab leases for an *opt-in* local Sim launcher.

Closing one tab cannot stop Sim while another tab remains attached. The final
tab's pagehide request starts a short grace period for refresh/navigation.
Stale leases expire only after a long browser-crash timeout. This component
never discovers, signals, or kills processes by name or by TCP port.
"""
from __future__ import annotations

import re
import threading
import time

_SESSION_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")


class BrowserTabLeases:
    def __init__(self, *, close_grace: float = 12.0, stale_after: float = 600.0,
                 max_tabs: int = 64):
        if not (0 < close_grace < stale_after and 1 <= max_tabs <= 128):
            raise ValueError("invalid bounded local UI lease parameters")
        self.close_grace = close_grace
        self.stale_after = stale_after
        self.max_tabs = max_tabs
        self.lock = threading.Lock()
        self._tabs: dict[str, float] = {}
        self._released: dict[str, float] = {}
        self._observed = False
        self._idle_since: float | None = None
        self._exiting = False

    def _expire(self, now: float) -> None:
        for identifier, last_seen in list(self._tabs.items()):
            if now - last_seen >= self.stale_after:
                del self._tabs[identifier]
        for identifier, released in list(self._released.items()):
            if now - released >= self.stale_after:
                del self._released[identifier]
        if self._observed and not self._tabs and self._idle_since is None:
            self._idle_since = now

    def update(self, action: str, tab_id: str, *, now: float | None = None) -> dict:
        if not isinstance(action, str) or action not in {"alive", "leave"}:
            raise ValueError("unsupported browser tab action")
        if type(tab_id) is not str or not _SESSION_ID.fullmatch(tab_id):
            raise ValueError("browser tab identifier must be a canonical UUID")
        timestamp = time.monotonic() if now is None else now
        with self.lock:
            self._expire(timestamp)
            if self._exiting:
                return {"accepted": False, "tabs": len(self._tabs),
                        "status": "closing"}
            if action == "leave":
                # Tombstone even if a pending first heartbeat completes later.
                # That request must not resurrect a tab that has gone away.
                if len(self._released) >= self.max_tabs * 4:
                    self._released = dict(sorted(self._released.items(),
                        key=lambda item: item[1])[-self.max_tabs * 2:])
                self._released[tab_id] = timestamp
                self._tabs.pop(tab_id, None)
                if self._observed and not self._tabs:
                    self._idle_since = timestamp
                return {"accepted": True, "tabs": len(self._tabs),
                        "status": "released"}
            if tab_id in self._released:
                return {"accepted": False, "tabs": len(self._tabs),
                        "status": "released"}
            if tab_id not in self._tabs and len(self._tabs) >= self.max_tabs:
                raise ValueError("maximum local Sim browser tabs exceeded")
            self._tabs[tab_id] = timestamp
            self._observed = True
            self._idle_since = None
            return {"accepted": True, "tabs": len(self._tabs), "status": "attached"}

    def claim_exit_if_idle(self, *, active_runs: int, now: float | None = None) -> bool:
        if type(active_runs) is not int or active_runs < 0:
            raise ValueError("active run count must be nonnegative")
        timestamp = time.monotonic() if now is None else now
        with self.lock:
            self._expire(timestamp)
            if (self._exiting or not self._observed or self._tabs or active_runs or
                self._idle_since is None or timestamp - self._idle_since < self.close_grace):
                return False
            self._exiting = True
            return True

    def active_count(self) -> int:
        with self.lock:
            return len(self._tabs)
