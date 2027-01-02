"""Local HTTP request handling, authentication and response boundaries."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .app_config import MAX_JSON_BYTES, ROOT, SCENARIO_INDEX
from .app_routes import UnknownApiRoute, dispatch_get, dispatch_post
from .domain import DocumentError
from .importers import ImportError as DocumentImportError
from .json_contract import loads_strict
from .run_lifecycle import now_utc

if TYPE_CHECKING:
    from .app_state import AppState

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
            "ui/workbench-controls.js", "ui/workbench-editor.js",
            "ui/workbench-execution.js", "ui/workbench-runtime.js",
            "ui/lldp.js", "ui/lacp.js", "ui/vrrp.js", "ui/native-control.js",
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
