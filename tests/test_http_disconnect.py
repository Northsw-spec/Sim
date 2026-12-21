"""Client disconnects do not trigger secondary HTTP error writes."""
from __future__ import annotations

import json
import io
import socket
import struct
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from urllib.request import urlopen
from unittest import mock

from sim.app import AppState, SimHTTPServer, SimRequestHandler


class HttpDisconnectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.state = AppState(Path(self.temporary.name) / "missing-engine",
                              Path(self.temporary.name) / "data", "test-key", "test-csrf")
        self.server = SimHTTPServer(("127.0.0.1", 0), self.state)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.root = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temporary.cleanup()

    def get_health(self):
        with urlopen(self.root + "/api/health", timeout=3) as response:
            return response.status, json.loads(response.read())

    def test_disconnect_before_and_after_response_leaves_service_usable(self):
        # A TCP peer may connect and disappear before it sends an HTTP request.
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=2):
            pass
        self.assertEqual(self.get_health()[0], 200)

        # A normal client can also close immediately after consuming the full
        # response. This is not a product failure or a reason to stop the app.
        self.assertEqual(self.get_health()[0], 200)
        self.assertEqual(self.get_health()[0], 200)
        self.assertEqual(self.state.workers, {})
        self.assertEqual(self.state.runs, {})

    def test_disconnect_during_post_response_does_not_send_secondary_error(self):
        headers_sent = threading.Event()
        peer_closed = threading.Event()
        body_write_attempted = threading.Event()
        error_handler_called = threading.Event()
        dispatch_calls = []
        original_error = SimRequestHandler._error
        original_json = SimRequestHandler._json

        def disconnected_json(handler, status, data):
            if handler.command != "POST" or handler.path != "/api/test-disconnect":
                return original_json(handler, status, data)
            raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw)))
            handler._headers()
            handler.end_headers()
            headers_sent.set()
            if not peer_closed.wait(timeout=3):
                raise AssertionError("test client did not close during response")
            body_write_attempted.set()
            # Deterministically model the socket error raised by the body
            # write after the client has reset its side of the connection.
            raise BrokenPipeError("test peer disconnected before response body")

        def observe_error(handler, status, code, message):
            error_handler_called.set()
            return original_error(handler, status, code, message)

        def dispatch(*args, **kwargs):
            dispatch_calls.append(args[2])
            return 200, {"accepted": True}

        body = b"{}"
        request = (
            f"POST /api/test-disconnect HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.server.server_port}\r\n"
            f"Origin: {self.root}\r\n"
            "Content-Type: application/json\r\n"
            "X-Sim-Access-Key: test-key\r\n"
            "X-Sim-CSRF: test-csrf\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + body

        with mock.patch.object(SimRequestHandler, "_json", disconnected_json), \
                mock.patch.object(SimRequestHandler, "_error", observe_error), \
                mock.patch("sim.http_handler.dispatch_post", side_effect=dispatch):
            client = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=2)
            try:
                client.sendall(request)
                response_headers = bytearray()
                while b"\r\n\r\n" not in response_headers:
                    response_headers.extend(client.recv(4096))
                self.assertTrue(headers_sent.wait(timeout=2))
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            finally:
                client.close()
                peer_closed.set()

            self.assertTrue(body_write_attempted.wait(timeout=2))
            # The accepted request is processed once; a broken response must
            # not be converted into a second 503 response attempt.
            self.assertEqual(dispatch_calls, ["/api/test-disconnect"])
            self.assertFalse(error_handler_called.is_set())
            self.assertEqual(self.state.workers, {})
            self.assertEqual(self.state.runs, {})

        self.assertEqual(self.get_health()[0], 200)

    def test_disconnect_after_real_documentation_preview_does_not_apply_or_persist(self):
        from sim import http_handler as handler_module
        from tools.documentation_source_fixture import workbook_bytes
        import base64

        empty = {
            "schemaVersion": 3, "id": "disconnect-document-preview",
            "revision": 0, "elements": [], "relations": [], "facts": [],
            "simulation": {"seed": 1, "simTimeLimit": "10s"},
            "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
        }
        saved = self.state.save_project({"document": empty})
        raw = workbook_bytes(report_wrapper=False, portless_pair=True)
        body = json.dumps({
            "document": empty,
            "mode": "source-documented-graph-v3",
            "files": [{"fileName": "consultant-training.xlsx",
                       "contentBase64": base64.b64encode(raw).decode("ascii")}],
        }, separators=(",", ":")).encode("utf-8")
        headers_sent = threading.Event()
        peer_closed = threading.Event()
        body_write_attempted = threading.Event()
        dispatch_results = []
        original_error = SimRequestHandler._error
        original_json = SimRequestHandler._json
        original_dispatch = handler_module.dispatch_post
        error_handler_called = threading.Event()

        def real_dispatch(*args, **kwargs):
            result = original_dispatch(*args, **kwargs)
            if args[2] == "/api/import/apply":
                dispatch_results.append(result)
            return result

        def disconnected_json(handler, status, data):
            if handler.path != "/api/import/apply":
                return original_json(handler, status, data)
            raw_response = json.dumps(data, separators=(",", ":")).encode("utf-8")
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw_response)))
            handler._headers()
            handler.end_headers()
            headers_sent.set()
            if not peer_closed.wait(timeout=3):
                raise AssertionError("documentation preview client did not disconnect")
            body_write_attempted.set()
            raise BrokenPipeError("test peer disconnected before preview body")

        def observe_error(handler, status, code, message):
            error_handler_called.set()
            return original_error(handler, status, code, message)

        request = (
            f"POST /api/import/apply HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.server.server_port}\r\n"
            f"Origin: {self.root}\r\n"
            "Content-Type: application/json\r\n"
            "X-Sim-Access-Key: test-key\r\n"
            "X-Sim-CSRF: test-csrf\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + body

        with mock.patch.object(SimRequestHandler, "_json", disconnected_json), \
                mock.patch.object(SimRequestHandler, "_error", observe_error), \
                mock.patch.object(handler_module, "dispatch_post", real_dispatch):
            client = socket.create_connection(
                ("127.0.0.1", self.server.server_port), timeout=2,
            )
            try:
                client.sendall(request)
                response_headers = bytearray()
                while b"\r\n\r\n" not in response_headers:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response_headers.extend(chunk)
                self.assertIn(b" 200 ", response_headers)
                self.assertTrue(headers_sent.wait(timeout=2))
                client.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0),
                )
            finally:
                client.close()
                peer_closed.set()

            self.assertTrue(body_write_attempted.wait(timeout=2))
            self.assertEqual(len(dispatch_results), 1)
            status, candidate = dispatch_results[0]
            self.assertEqual(status, 200)
            self.assertTrue(candidate["documentationOnly"])
            self.assertFalse(candidate["engineCompilable"])
            self.assertEqual(candidate["added"], {
                "elements": 2, "relations": 1, "facts": 0,
            })
            self.assertFalse(error_handler_called.is_set())

        # Preview is a pure candidate; disconnect never applies it to the
        # active project, creates a project, or changes the run journal.
        reopened = self.state.load_project(saved["id"])
        self.assertEqual(reopened["document"], saved["document"])
        self.assertEqual([item["id"] for item in self.state.list_projects()],
                         [saved["id"]])
        self.assertEqual(self.state.runs, {})
        self.assertEqual(self.get_health()[0], 200)

    def test_disconnect_during_get_response_is_transport_only(self):
        headers_sent = threading.Event()
        peer_closed = threading.Event()
        injected = []
        original_json = SimRequestHandler._json

        def disconnected_json(handler, status, data):
            if (handler.command != "GET" or handler.path != "/api/health"
                    or injected):
                return original_json(handler, status, data)
            injected.append(True)
            raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw)))
            handler._headers()
            handler.end_headers()
            headers_sent.set()
            if not peer_closed.wait(timeout=3):
                raise AssertionError("test client did not close during response")
            raise ConnectionResetError("test peer disconnected during GET response")

        request = (f"GET /api/health HTTP/1.1\r\n"
                   f"Host: 127.0.0.1:{self.server.server_port}\r\n"
                   "Connection: close\r\n\r\n").encode("ascii")
        logs = io.StringIO()
        with mock.patch.object(SimRequestHandler, "_json", disconnected_json), \
                redirect_stderr(logs):
            client = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=2)
            try:
                client.sendall(request)
                response_headers = bytearray()
                while b"\r\n\r\n" not in response_headers:
                    response_headers.extend(client.recv(4096))
                self.assertTrue(headers_sent.wait(timeout=2))
            finally:
                client.close()
                peer_closed.set()
            self.assertEqual(self.get_health()[0], 200)
        self.assertNotIn("Exception occurred during processing", logs.getvalue())
