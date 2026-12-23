"""Local UI lifecycle: no arbitrary port/process kills; source-only contracts."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from sim.app import AppState, SimHTTPServer, bind_local_server, main
from sim.ui_lifecycle import BrowserTabLeases

ROOT = Path(__file__).resolve().parents[1]
A = "abcdef01-0000-4000-8000-000000000001"
B = "00000000-0000-4000-8000-000000000002"


class BrowserTabLeaseTests(unittest.TestCase):
    def test_tab_leases_require_canonical_id_and_bounded_actions(self):
        lease = BrowserTabLeases(close_grace=3, stale_after=100, max_tabs=2)
        for action, identifier in (("bad", A), ([], A), ({}, A), ("alive", "abc"),
                                   ("alive", A.upper()), ("leave", None)):
            with self.subTest(action=action, identifier=identifier):
                with self.assertRaises(ValueError):
                    lease.update(action, identifier, now=2)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=400))
        self.assertEqual(lease.update("alive", A, now=401)["tabs"], 1)
        self.assertEqual(lease.update("alive", B, now=401)["tabs"], 2)
        with self.assertRaisesRegex(ValueError, "maximum"):
            lease.update("alive", "00000000-0000-4000-8000-000000000003", now=402)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=420))
        self.assertEqual(lease.update("leave", A, now=421)["tabs"], 1)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=450))
        self.assertEqual(lease.update("leave", B, now=451)["tabs"], 0)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=453))
        self.assertFalse(lease.claim_exit_if_idle(active_runs=1, now=456))
        self.assertTrue(lease.claim_exit_if_idle(active_runs=0, now=456))
        self.assertEqual(lease.update("alive", A, now=457)["status"], "closing")

    def test_refresh_and_delayed_heartbeat_cannot_resurrect_closed_tab(self):
        lease = BrowserTabLeases(close_grace=10, stale_after=120)
        lease.update("alive", A, now=10)
        lease.update("leave", A, now=11)
        self.assertEqual(lease.update("alive", A, now=12)["status"], "released")
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=19))
        lease.update("alive", B, now=20)  # refresh/open in another tab
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=80))
        lease.update("leave", B, now=81)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=90))
        self.assertTrue(lease.claim_exit_if_idle(active_runs=0, now=92))

    def test_abrupt_browser_crash_expires_only_after_timeout(self):
        lease = BrowserTabLeases(close_grace=10, stale_after=600)
        lease.update("alive", A, now=5)
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=604))
        self.assertFalse(lease.claim_exit_if_idle(active_runs=0, now=605))
        self.assertTrue(lease.claim_exit_if_idle(active_runs=0, now=616))


class BrowserTabHttpTests(unittest.TestCase):
    def test_last_tab_shutdown_closes_run_admission_under_the_same_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/nonexistent-Sim-engine"), Path(temporary) / "data",
                             "key", "csrf")
            server = SimHTTPServer(("127.0.0.1", 0), state)
            try:
                server.ui_tabs.update("alive", A, now=1)
                server.ui_tabs.update("leave", A, now=2)
                with mock.patch.object(server.ui_tabs, "claim_exit_if_idle", return_value=False):
                    self.assertFalse(server._claim_idle_shutdown())
                self.assertFalse(state._closing_for_last_tab)
                with mock.patch.object(server.ui_tabs, "claim_exit_if_idle", return_value=True):
                    self.assertTrue(server._claim_idle_shutdown())
                self.assertTrue(state._closing_for_last_tab)
                with self.assertRaisesRegex(RuntimeError, "shutting down"):
                    state.start_run({"scenarioId": "direct-hosts"})
                self.assertFalse(state.runs)
            finally:
                server.server_close()

    def test_auto_fallback_binds_next_free_port_without_touching_original_listener(self):
        # A previous Sim instance (or another service) may own the default
        # port. Never terminate it; simply bind the next available loopback.
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            first = occupied.getsockname()[1]
            self.assertLess(first, 65526)
            state = AppState(Path("/nonexistent-Sim-engine"), Path(temporary)/"data",
                             "key", "csrf")
            with self.assertRaises(OSError):
                bind_local_server("127.0.0.1", first, state, auto_port=False)
            server = bind_local_server("127.0.0.1", first, state, auto_port=True)
            try:
                self.assertGreater(server.server_port, first)
                self.assertLessEqual(server.server_port, first+9)
                self.assertEqual(server.server_address[0], "127.0.0.1")
                # The pre-existing service remains bound and untouched.
                self.assertEqual(occupied.getsockname()[1], first)
                with socket.socket() as collision:
                    self.assertEqual(collision.connect_ex(("127.0.0.1", first)), 0)
            finally:
                server.server_close()

    def test_cli_explicit_port_never_falls_back(self):
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            port = occupied.getsockname()[1]
            with mock.patch("sim.app.serve") as serve:
                self.assertEqual(main(["--port", str(port), "--auto-port",
                    "--engine-root", str(Path(temporary)/"engine"),
                    "--data-dir", str(Path(temporary)/"data")]), 0)
                self.assertFalse(serve.call_args.kwargs["auto_port"])
                self.assertEqual(serve.call_args.args[1], port)
                serve.reset_mock()
                self.assertEqual(main(["--auto-port"]), 0)
                self.assertTrue(serve.call_args.kwargs["auto_port"])
                self.assertEqual(serve.call_args.args[1], 8765)

    def test_only_authenticated_same_origin_tabs_can_release_server(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/nonexistent-Sim-engine"), Path(temporary) / "data",
                             "test-secret", "test-csrf")
            server = SimHTTPServer(("127.0.0.1", 0), state)
            server.ui_tabs.close_grace = 0.1
            base = f"http://127.0.0.1:{server.server_port}"
            thread = threading.Thread(target=server.serve_forever,
                                      kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            server.watch_last_tab()

            def request(path, data=None, *, auth=True, csrf=True, origin=True):
                headers = {"Content-Type": "application/json"}
                if auth:
                    headers["X-Sim-Access-Key"] = "test-secret"
                if csrf:
                    headers["X-Sim-CSRF"] = "test-csrf"
                if origin:
                    headers["Origin"] = base
                req = urllib.request.Request(base + path, headers=headers,
                    data=json.dumps(data).encode() if data is not None else None,
                    method="POST" if data is not None else "GET")
                with urllib.request.urlopen(req, timeout=3) as response:
                    return response.status, response.read(), response.headers
            try:
                status, page, _ = request("/")
                self.assertEqual(status, 200)
                self.assertIn(b'<script defer src="/ui-lifecycle.js"></script>', page)
                for page_path in ("/advanced", "/classic", "/v3", "/legacy"):
                    with self.assertRaises(urllib.error.HTTPError) as retired:
                        request(page_path)
                    self.assertEqual(retired.exception.code, 404)
                code, js, headers = request("/ui-lifecycle.js")
                self.assertEqual(code, 200)
                self.assertEqual(headers["Content-Type"], "text/javascript; charset=utf-8")
                self.assertIn(b"pagehide", js)
                self.assertIn(b"keepalive:true", js)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    request("/api/ui/session", {"action": "leave", "tabId": A}, auth=False)
                self.assertEqual(error.exception.code, 401)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    request("/api/ui/session", {"action": "leave", "tabId": A}, csrf=False)
                self.assertEqual(error.exception.code, 403)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    request("/api/ui/session", {"action": "leave", "tabId": A}, origin=False)
                self.assertEqual(error.exception.code, 403)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    request("/api/ui/session", {"action": "alive", "tabId": A, "extra": 1})
                self.assertEqual(error.exception.code, 400)
                self.assertEqual(json.loads(request("/api/ui/session",
                    {"action": "alive", "tabId": A})[1])["tabs"], 1)
                self.assertEqual(json.loads(request("/api/ui/session",
                    {"action": "alive", "tabId": B})[1])["tabs"], 2)
                request("/api/ui/session", {"action": "leave", "tabId": A})
                time.sleep(0.35)
                self.assertTrue(thread.is_alive(), "one remaining tab must keep app alive")
                request("/api/ui/session", {"action": "leave", "tabId": B})
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive(), "last tab must stop local server")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    @unittest.skipUnless(os.name == "posix" and hasattr(signal, "SIGHUP"),
                         "terminal SIGHUP is a Linux/POSIX-specific contract")
    def test_terminal_sighup_releases_port_without_killing_unrelated_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            env.pop("SIM_EXIT_WITH_LAST_TAB", None)
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "tools/run_local.py"),
                 "--host", "127.0.0.1", "--port", str(port),
                 "--engine-root", str(Path(tmp) / "no-engine"),
                 "--data-dir", str(Path(tmp) / "data")],
                cwd=ROOT, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, start_new_session=True)
            try:
                for _ in range(50):
                    if proc.poll() is not None:
                        raise AssertionError("Sim quit before terminal shutdown: " +
                            (proc.stdout.read() if proc.stdout else ""))
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail("Sim never opened its loopback listener")
                os.kill(proc.pid, signal.SIGHUP)
                self.assertEqual(proc.wait(timeout=5), 0)
                with socket.socket() as sock:
                    sock.settimeout(0.2)
                    self.assertNotEqual(sock.connect_ex(("127.0.0.1", port)), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()


if __name__ == "__main__":
    unittest.main()
