"""Local HTTP server binding and browser-tab lifecycle."""
from __future__ import annotations

import errno
import threading
from http.server import ThreadingHTTPServer
from typing import TYPE_CHECKING

from .http_handler import SimRequestHandler
from .ui_lifecycle import BrowserTabLeases

if TYPE_CHECKING:
    from .app_state import AppState

class SimHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], state: AppState):
        self.app_state = state
        self.ui_tabs = BrowserTabLeases()
        self._ui_watcher_stop = threading.Event()
        self._ui_watcher: threading.Thread | None = None
        super().__init__(address, SimRequestHandler)

    def watch_last_tab(self) -> None:
        """Opt in only for packaged local ./Sim, never web tests by default."""
        if self._ui_watcher is not None:
            return

        def run() -> None:
            while not self._ui_watcher_stop.wait(1.0):
                if self._claim_idle_shutdown():
                    print("Last Sim browser tab closed; stopping owned service and runs.",
                          flush=True)
                    # Called from a DIFFERENT thread from serve_forever, as
                    # required by BaseServer.shutdown's threading contract.
                    self.shutdown()
                    return

        self._ui_watcher = threading.Thread(target=run,
            daemon=True, name="sim-last-tab-watch")
        self._ui_watcher.start()

    def _claim_idle_shutdown(self) -> bool:
        """Close run admission atomically with the last-tab idle decision."""
        with self.app_state.lock:
            active = self.app_state._active_run_count()
            if not self.ui_tabs.claim_exit_if_idle(active_runs=active):
                return False
            # A request can finish preflight while the watcher is closing.
            # Admission checks this flag under the same lock.
            self.app_state._closing_for_last_tab = True
            return True

    def server_close(self) -> None:
        self._ui_watcher_stop.set()
        try:
            self.app_state.shutdown()
        finally:
            super().server_close()

    def shutdown(self) -> None:
        super().shutdown()
        self.app_state.shutdown()


def bind_local_server(host: str, port: int, state: AppState, *,
                      auto_port: bool = False) -> SimHTTPServer:
    """Only try binding local ports; never inspect or terminate another process.

    Auto-selection is opt-in from the packaged ./Sim launcher and only when
    the user did not select an explicit --port. A competing old Sim may hold
    8765, but it does not own any right to force the new app to exit.
    """
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError("port must be an integer from 1 through 65535")
    last_port = min(65535, port + 9) if auto_port else port
    for candidate in range(port, last_port + 1):
        try:
            server = SimHTTPServer((host, candidate), state)
        except OSError as error:
            if error.errno != errno.EADDRINUSE or candidate == last_port:
                if error.errno == errno.EADDRINUSE and auto_port:
                    raise OSError(errno.EADDRINUSE,
                        f"all localhost ports {port}–{last_port} are occupied; "
                        "close an unused instance or supply --port manually") from error
                raise
            continue
        if candidate != port:
            print(f"Local port {port} is occupied. Sim selected {candidate} "
                  "without stopping the existing service.", flush=True)
        return server
    raise AssertionError("bounded localhost bind loop exhausted unexpectedly")
