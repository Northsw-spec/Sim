"""Local Chrome application entry point and process lifecycle.

The public imports below preserve the existing sim.app interface.
"""
from __future__ import annotations

import argparse
import os
import secrets
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from .app_config import ROOT
from .app_state import AppState
from .http_handler import SimRequestHandler
from .http_server import SimHTTPServer, bind_local_server
from .import_service import apply_import

def serve(host: str = "127.0.0.1", port: int = 8765,
          engine_root: Path | None = None, data_root: Path | None = None,
          *, auto_port: bool = False) -> None:
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    engine = engine_root or Path(os.environ.get("SIM_ENGINE_ROOT", "/workspace/Sim-engine"))
    storage = data_root or Path(os.environ.get("SIM_DATA_DIR", str(ROOT / "work" / "app-data")))
    access_key = secrets.token_urlsafe(36)
    csrf_token = secrets.token_urlsafe(32)
    state = AppState(engine, storage, access_key, csrf_token)
    server = bind_local_server(host, port, state, auto_port=auto_port)
    # A forked/test server must not stop itself merely because a browser tab
    # visited it. Only the trusted packaged Linux launcher opts in.
    if os.environ.get("SIM_EXIT_WITH_LAST_TAB") == "1":
        server.watch_last_tab()
    print(f"Sim local URL: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Sim temporary access key: {access_key}", flush=True)
    print(f"Sim data directory: {state.data_root}", flush=True)
    print(f"Sim engine available: {state.engine_info()['available']}", flush=True)
    # Closing a Linux terminal delivers SIGHUP; service managers usually
    # deliver SIGTERM. Default Python termination would skip server_close()
    # and strand the native runner's process group. Convert both to a normal
    # unwind, restoring previous signal handlers before returning.
    previous_handlers = {}
    if threading.current_thread() is threading.main_thread():
        def stop_from_terminal(_signal_number: int, _frame: Any) -> None:
            raise KeyboardInterrupt

        for signum in (signal.SIGHUP, signal.SIGTERM):
            previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, stop_from_terminal)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nStopping Sim local service and its owned subprocesses.", flush=True)
    finally:
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None,
                        help="force a specific local port; disables automatic fallback")
    parser.add_argument("--auto-port", action="store_true",
                        help="if default port is busy, try 9 subsequent localhost ports")
    parser.add_argument("--engine-root", type=Path)
    parser.add_argument("--data-dir", type=Path)
    args = parser.parse_args(argv)
    selected_port = args.port if args.port is not None else 8765
    if not (1 <= selected_port <= 65535):
        parser.error("--port must be from 1 to 65535")
    try:
        serve(args.host, selected_port, args.engine_root, args.data_dir,
              auto_port=args.auto_port and args.port is None)
    except OSError as error:
        print(f"Sim could not start: {error}", file=sys.stderr)
        return 2
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
