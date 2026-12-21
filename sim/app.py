"""Local Chrome application service for Sim.

The web process owns projects, validation, imports and OMNeT++ process control.
It has no network protocol simulator: every run is delegated to the real
version-pinned OMNeT++/INET runner.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import html
import json
import os
import re
import shutil
import secrets
import signal
import subprocess
import sys
import threading
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .projects import ProjectStoreMixin
from .import_service import apply_import
from .domain import DocumentError
from .importers import ImportError as DocumentImportError
from .ui_lifecycle import BrowserTabLeases
from .model_catalogue import ModelCatalogueMixin
from .app_routes import UnknownApiRoute, dispatch_get, dispatch_post
from .run_lifecycle import RunLifecycleMixin, now_utc
from .run_evidence_store import RunEvidenceStoreMixin
from .run_observations import RunObservationsMixin
from .json_contract import loads_strict
from .live_control import LiveControlMixin
from .app_config import INVENTORY_PATH, MAX_JSON_BYTES, ROOT, SCENARIO_INDEX
from .engine_run_api import EngineRunApiMixin
from .engine_run_setup import EngineRunSetupMixin
from .engine_run_worker import EngineRunWorkerMixin


class AppState(ModelCatalogueMixin, RunLifecycleMixin, RunEvidenceStoreMixin,
               RunObservationsMixin, ProjectStoreMixin, LiveControlMixin,
               EngineRunSetupMixin, EngineRunWorkerMixin, EngineRunApiMixin):
    LIVE_TIMEOUT_SECONDS = 180

    def __init__(self, engine_root: Path, data_root: Path, access_key: str, csrf_token: str):
        self.engine_root = engine_root.resolve()
        self.data_root = data_root.resolve()
        self.projects_root = self.data_root / "projects"
        self.runs_root = self.data_root / "runs"
        self.extensions_root = self.data_root / "extensions"
        self.data_root.mkdir(parents=True, exist_ok=True)
        for storage_root in (self.projects_root, self.runs_root, self.extensions_root):
            if storage_root.is_symlink():
                raise RuntimeError(f"application storage directory must not be a symlink: {storage_root.name}")
            storage_root.mkdir(parents=True, exist_ok=True)
        self.access_key = access_key
        self.csrf_token = csrf_token
        self._live_control_key = secrets.token_bytes(32)
        self.inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
        self.scenarios = SCENARIO_INDEX["scenarios"]
        self.runs: dict[str, dict[str, Any]] = {}
        self.workers: dict[str, threading.Thread] = {}
        self.extensions: dict[str, Path] = {}
        self.lock = threading.RLock()
        self._run_operation_lock_guard = threading.Lock()
        self._run_operation_locks: dict[str, dict[str, Any]] = {}
        self.extension_lock = threading.Lock()
        self._shutting_down = threading.Event()
        self._recover_project_transactions()
        self._recover_runs()


class SimRequestHandler(BaseHTTPRequestHandler):
    server_version = "SimLocal/0.1"
    timeout = 15
    sys_version = ""

    def handle_one_request(self) -> None:
        """Treat peer disconnects as transport completion, not app failure.

        The base handler writes error bodies after route code returns. A peer
        may close while headers or a body are being sent, so contain only the
        concrete socket disconnect exceptions at this request boundary.
        Application, storage, and security errors continue through their
        normal handlers.
        """
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            self.close_connection = True

    @property
    def state(self) -> AppState:
        return self.server.app_state  # type: ignore[attr-defined]

    def _headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'")

    def _json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._headers()
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})

    def _single_header(self, name: str) -> str | None:
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def _host_allowed(self) -> bool:
        return self._single_header("Host") == f"127.0.0.1:{self.server.server_port}"

    def _origin_allowed(self) -> bool:
        return self._single_header("Origin") == f"http://127.0.0.1:{self.server.server_port}"

    def _secret_header_matches(self, name: str, expected: str) -> bool:
        value = self._single_header(name)
        return value is not None and secrets.compare_digest(
            value.encode("utf-8"), expected.encode("utf-8")
        )

    def _authorized(self) -> bool:
        return self._secret_header_matches("X-Sim-Access-Key", self.state.access_key)

    def _csrf_valid(self) -> bool:
        return self._secret_header_matches("X-Sim-CSRF", self.state.csrf_token)

    def _body(self) -> dict[str, Any]:
        if (self._single_header("Content-Type") is None
                or self.headers.get_content_type() != "application/json"):
            raise ValueError("Content-Type must be application/json")
        length = self._single_header("Content-Length")
        if (self.headers.get_all("Transfer-Encoding") is not None or length is None
                or not length.isascii() or not length.isdecimal() or len(length) > 10):
            raise ValueError("one decimal Content-Length and no Transfer-Encoding required")
        size = int(length)
        if size < 1 or size > MAX_JSON_BYTES:
            raise ValueError(f"request body must be from 1 byte to {MAX_JSON_BYTES} bytes")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ValueError("incomplete request body")
        result = loads_strict(raw)
        if not isinstance(result, dict):
            raise ValueError("request JSON must be an object")
        return result

    @staticmethod
    def _legacy_worker_bytes() -> bytes:
        """Serve the exact vendored ELK worker, split only for Git transport.

        No download or CDN occurs at runtime. The assembled bytes are checked
        against the SHA-256 of the user-supplied YadiLab legacy worker.
        """
        parts = [
            ROOT / "webapp" / "legacy" / "vendor" / f"elk-worker-part-{i:02d}.txt"
            for i in range(25)
        ]
        if not all(path.is_file() and not path.is_symlink() for path in parts):
            raise FileNotFoundError("complete pinned ELK worker is unavailable")
        body = b"".join(path.read_bytes() for path in parts)
        if hashlib.sha256(body).hexdigest() != (
            "275e6caf4af71c06f5afd673939bdb4c9a0edf6ad97b32476cb7bc6cfdc09d86"
        ):
            raise RuntimeError("local ELK worker SHA256 mismatch")
        return body

    def _legacy_asset(self, path: str) -> tuple[bytes, str] | None:
        """Explicit same-origin legacy UI assets; no arbitrary path traversal."""
        allowed = {
            "styles.css", "sim-overrides.css", "sim-ui.js", "sim-adapter.js",
            "ui/workbench-controls.js", "ui/workbench-runtime.js",
            "documentation-layout.js", "documentation-rail-router.js",
            "sim-import.js", "sim-import-coverage.js", "sim-import-documentation.js",
            "sim-import-guided-documentation.js", "sim-import-inspection.js", "sim-import-mapping.js",
            "sim-import-source-evidence.js", "sim-projects.js",
            "sim-run-evidence.js",
            "sim-run-timeline.js", "sim-run-controller.js", "sim-inspector.js",
            "sim-inspector-contracts.js", "sim-inspector-facts.js",
            "sim-inspector-layer2.js", "sim-inspector-routing.js",
            "sim-inspector-services.js", "sim-inspector-applications.js",
            "sim-inspector-media.js", "sim-inspector-node-editor.js",
            "sim-inspector-operations.js",
            "sim-documentation.js", "sim-fault-lab.js",
            "sim-kernel-replay.js", "sim-training.js", "sim-native-workbench.js",
            "model.js", "canvas.js", "ui/dom.js", "ui/layout-controller.js",
            "ui/topology-actions.js", "ui/workspace-actions.js",
            "ui/workspace-panels.js", "ui/workspace-session.js",
            "features/layout/elk.js", "vendor/elk-api.js",
            "vendor/ELK-LICENSE.md", "vendor/NOTICE.md",
        }
        relative = path.removeprefix("/legacy/")
        if path == "/legacy/vendor/elk-worker.js":
            return self._legacy_worker_bytes(), "text/javascript; charset=utf-8"
        if relative not in allowed:
            return None
        file_path = ROOT / "webapp" / "legacy" / relative
        if file_path.is_symlink() or not file_path.is_file():
            raise FileNotFoundError("missing declared local UI asset")
        mime = {
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".md": "text/plain; charset=utf-8",
        }[file_path.suffix]
        return file_path.read_bytes(), mime

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_allowed():
            self._error(HTTPStatus.FORBIDDEN, "HOST_REJECTED", "Sim accepts requests only through 127.0.0.1")
            return
        path = urlsplit(self.path).path
        if path == "/":
            # The approved YadiLab topology workbench edits canonical
            # NetworkDocument v3; this is NOT the old v1/v2 editor.
            raw = (ROOT / "webapp" / "legacy" / "index.html").read_text(
                encoding="utf-8"
            )
            raw = raw.replace("{{APP_NAME}}", "Sim")
            raw = raw.replace(
                'accept=".yadilab,application/json,.json,',
                'accept=".sim,application/json,.json,'
            )
            raw = raw.replace(
                "Spara skriver riktiga <code>.yadilab</code>-filer på din dator via den lokala servern.",
                "Spara lagrar v3-projekt i Sims lokala projektarkiv. "
                "Exportera JSON hämtar en .sim-kopia till datorn."
            )
            raw = raw.replace(
                'href="/styles.css"', 'href="/legacy/styles.css"'
            )
            raw = raw.replace(
                '<script src="/vendor/elk-api.js"></script>',
                '<script src="/legacy/vendor/elk-api.js"></script>'
            )
            raw = raw.replace(
                '<script type="module" src="/app.js"></script>',
                '<script src="/api-client.js"></script>\n'
                '<script src="/run-proof-label.js"></script>\n'
                '<script type="module" src="/legacy/sim-ui.js"></script>'
            )
            raw = raw.replace(
                "</head>",
                '<link rel="stylesheet" href="/legacy/sim-overrides.css">\n'
                '<link rel="icon" type="image/svg+xml" href="/favicon.svg">\n</head>'
            )
            raw = raw.replace(
                "<body>", '<body data-csrf-token="{{CSRF_TOKEN}}">'
            )
            # Keep approved YadiLab source unchanged on disk; mount the
            # current v3 DHCP capture tool as a same-page feature.
            toolbar = '<button id="save-project" class="btn btn-primary" type="button">Spara projekt</button>'
            if raw.count(toolbar) != 1:
                raise RuntimeError("approved YadiLab toolbar source has changed")
            raw = raw.replace(toolbar,
                '<button id="dhcp-pcap-open" class="btn btn-outline" type="button">DHCP-PCAP</button>'
                + toolbar)
            raw = raw.replace("</body>", """
<dialog id="dhcp-pcap-dialog" aria-label="Analys av verklig DHCP-PCAP">
  <h2>Analysera DHCP-PCAP</h2>
  <p>Analysen granskar original-PCAP och är inte i sig bevis för en körning i INET.</p>
  <input id="dhcp-pcap-file" type="file" accept=".pcap,application/vnd.tcpdump.pcap">
  <button id="dhcp-analyze" type="button">Analysera PCAP</button>
  <button id="dhcp-pcap-close" type="button">Stäng</button>
  <pre id="dhcp-pcap-result" role="status" aria-live="polite"></pre>
</dialog>
</body>""")
            raw = raw.replace(
                "</body>",
                '<script defer src="/ui-lifecycle.js"></script>\n</body>'
            )
            raw = raw.replace(
                "{{CSRF_TOKEN}}", html.escape(self.state.csrf_token, quote=True)
            )
            body = raw.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/legacy/"):
            try:
                local_asset = self._legacy_asset(path)
            except (FileNotFoundError, RuntimeError) as error:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "UI_ASSET_INVALID", str(error))
                return
            if local_asset is not None:
                body, mime = local_asset
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self._headers()
                self.end_headers()
                self.wfile.write(body)
                return
        assets = {
            "/api-client.js": "api-client.js",
            "/run-proof-label.js": "run-proof-label.js",
            "/ui-lifecycle.js": "ui-lifecycle.js",
            "/favicon.svg": "favicon.svg",
        }
        if path in assets:
            asset = ROOT / "webapp" / assets[path]
            body = asset.read_bytes()
            content_type = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}[asset.suffix]
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if not path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
            return
        if path != "/api/health" and not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        try:
            # Evidence archives are streamed by HTTP transport; JSON routes
            # are exclusively resolved in the authenticated product API layer.
            evidence = re.fullmatch(r"/api/runs/([^/]+)/evidence", path)
            if evidence:
                run_id = evidence.group(1)
                with self.state.archive_run_evidence(run_id) as archive:
                    archive.seek(0, os.SEEK_END)
                    byte_count = archive.tell()
                    archive.seek(0)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Disposition",
                                     f'attachment; filename="sim-evidence-{run_id}.tar.gz"')
                    self.send_header("Content-Length", str(byte_count))
                    self._headers()
                    self.end_headers()
                    shutil.copyfileobj(archive, self.wfile, length=65536)
            else:
                result = dispatch_get(
                    self.state, path, self.path,
                    root=ROOT, scenario_index=SCENARIO_INDEX,
                )
                self._json(HTTPStatus.OK, result)
        except UnknownApiRoute:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except RuntimeError as error:
            self._error(HTTPStatus.CONFLICT, "EVIDENCE_UNAVAILABLE", str(error))
        except (ValueError, DocumentError) as error:
            self._error(HTTPStatus.BAD_REQUEST, getattr(error, "code", "INVALID_REQUEST"), str(error))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_allowed() or not self._origin_allowed():
            self._error(HTTPStatus.FORBIDDEN, "ORIGIN_REJECTED", "mutating API calls must originate from this local Sim page")
            return
        if not self._csrf_valid():
            self._error(HTTPStatus.FORBIDDEN, "CSRF_REJECTED", "missing or invalid local request token")
            return
        if not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        path = urlsplit(self.path).path
        try:
            payload = self._body()
            status, response = dispatch_post(
                self.state, self.server.ui_tabs, path, payload,
            )
            self._json(status, response)
        except UnknownApiRoute:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except RuntimeError as error:
            self._error(HTTPStatus.CONFLICT, "REVISION_CONFLICT", str(error))
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except DocumentError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except DocumentImportError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except (ValueError, TypeError, json.JSONDecodeError) as error:
            self._error(HTTPStatus.BAD_REQUEST, "INVALID_REQUEST", str(error))
        except subprocess.TimeoutExpired as error:
            self._error(HTTPStatus.GATEWAY_TIMEOUT, "EXTENSION_BUILD_TIMEOUT", str(error))
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            # A response cannot be delivered after the peer closes. In
            # particular, do not convert BrokenPipeError (an OSError) into
            # a second response attempt from the broad local-I/O handler.
            self.close_connection = True
        except OSError:
            # Disk exhaustion, permissions or temporary I/O faults are local
            # service failures. Never label them as an invalid source model,
            # and never leak internal filesystem paths in a JSON response.
            self._error(
                HTTPStatus.SERVICE_UNAVAILABLE, "LOCAL_IO_ERROR",
                "local storage or native I/O is unavailable",
            )

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[{now_utc()}] {self.address_string()} {format % args}\n")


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
                with self.app_state.lock:
                    active = self.app_state._active_run_count()
                if self.ui_tabs.claim_exit_if_idle(active_runs=active):
                    print("Last Sim browser tab closed; stopping owned service and runs.",
                          flush=True)
                    # Called from a DIFFERENT thread from serve_forever, as
                    # required by BaseServer.shutdown's threading contract.
                    self.shutdown()
                    return

        self._ui_watcher = threading.Thread(target=run,
            daemon=True, name="sim-last-tab-watch")
        self._ui_watcher.start()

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
