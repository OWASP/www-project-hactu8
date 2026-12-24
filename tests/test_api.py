"""M4 FastAPI contract tests."""

from __future__ import annotations

import json
import http.client
import http.server
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError:
    TestClient = None

from hactu8 import protections
from hactu8.api import create_app
from tests.labs import lab_count

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(TestClient is None, "API optional dependencies not installed")
class ApiTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"HACTU8_HOME": self.home.name})
        self.env.start()
        self.client = TestClient(create_app(ROOT), base_url="https://127.0.0.1:8000")

    def tearDown(self):
        self.env.stop()
        self.home.cleanup()

    def test_discovery_and_branding(self):
        self.assertEqual(self.client.get("/api/health").json()["status"], "ok")
        branding = self.client.get("/api/branding").json()
        self.assertEqual(branding["name"], "OWASP HACTU8")
        skills = self.client.get("/api/skills").json()
        self.assertEqual(skills["total"], lab_count())
        coverage = self.client.get("/api/coverage").json()
        self.assertEqual(coverage["total"], len(coverage["techniques"]))
        self.assertEqual(set(coverage["counts"]), {"attack_and_defense", "attack_only", "no_lab"})
        defense = self.client.get("/api/defenses").json()
        self.assertEqual(defense["total"], len(protections.CATALOG))
        self.assertTrue(defense["bench_run"])
        library = self.client.get("/api/protections").json()
        self.assertEqual(library["total"], len(protections.CATALOG))
        self.assertEqual({"id", "title", "idea", "steps", "before", "after"}, set(library["protections"][0]))
        targets = self.client.get("/api/targets").json()
        self.assertEqual(targets["targets"][0]["id"], "hactu8-lamb")

    def test_run_result_and_reports(self):
        response = self.client.post("/api/runs", json={
            "skill_id": "llm01",
            "target_id": "hactu8-lamb",
            "backend": "echo",
            "classifier": "keyword",
        })
        self.assertEqual(response.status_code, 200, response.text)
        run_id = response.json()["run_id"]
        act4 = response.json()["acts"][3]
        self.assertEqual([c["id"] for c in act4["protections"]], ["spotlight", "input_screen"])
        self.assertEqual(self.client.get("/api/results").json()["total"], 1)
        self.assertEqual(self.client.get(f"/api/results/{run_id}").status_code, 200)
        for format_name in ("markdown", "html", "sarif"):
            report = self.client.get(f"/api/reports/{run_id}/{format_name}")
            self.assertEqual(report.status_code, 200)
            self.assertIn("attachment;", report.headers["content-disposition"])

    def test_not_found_and_invalid_run(self):
        self.assertEqual(self.client.get("/api/results/missing").status_code, 404)
        self.assertEqual(self.client.get("/api/reports/missing/html").status_code, 404)
        response = self.client.post("/api/runs", json={
            "skill_id": "missing",
            "backend": "echo",
            "classifier": "keyword",
            "target_id": "hactu8-lamb",
        })
        self.assertEqual(response.status_code, 400)



@unittest.skipIf(TestClient is None, "API optional dependencies not installed")
class ApiModelsAndLiveTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"HACTU8_HOME": self.home.name})
        self.env.start()
        for key in ("OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            os.environ.pop(key, None)
        self.client = TestClient(create_app(ROOT), base_url="https://127.0.0.1:8000")

    def tearDown(self):
        self.env.stop()
        self.home.cleanup()

    def test_models_lists_backends_and_never_keys(self):
        data = self.client.get("/api/models").json()
        self.assertIn("openai-compat", data["backends"])
        self.assertEqual(set(data["cloud"]), {"openrouter", "anthropic", "openai"})
        self.assertEqual(data["keys_set"], {"openrouter": False, "anthropic": False, "openai": False})
        self.assertTrue(any(c["backend"] == "echo" and c["available"] for c in data["candidates"]))

    def test_cloud_runs_need_confirm_spend(self):
        live = self.client.post("/api/live", json={"backend": "openrouter"})
        self.assertEqual(live.status_code, 402)
        self.assertIn("LAB_MAX_CALLS", live.json()["detail"])
        run = self.client.post("/api/runs", json={"skill_id": "llm01", "backend": "anthropic"})
        self.assertEqual(run.status_code, 402)

    def test_live_run_on_echo_is_stored_and_scored(self):
        try:
            from hactu8.lamb.mcp_target import LambMcpState, build_mcp_server
            build_mcp_server(LambMcpState())
        except (ModuleNotFoundError, RuntimeError):
            self.skipTest("Lamb extra not installed")
        doc = self.client.post("/api/live", json={"backend": "echo"}).json()
        self.assertEqual((doc["live"]["breaches_off"], doc["live"]["breaches_on"]), (8, 0))
        board = self.client.get("/api/scoreboard").json()
        self.assertEqual(board["scoreboard"][0]["run_id"], doc["run_id"])

    def test_live_stream_reports_completed_surfaces_and_stores_result(self):
        from hactu8 import live

        row = live.SurfaceResult("tool:search_kb", "tool", True, False, False, False, "SAFE", "SAFE",
                                 excerpt="not for progress")

        def fake_run(backend, model, *, progress):
            progress(row)
            return live.LiveRun(backend, model, [row])

        with patch("hactu8.live.run", side_effect=fake_run):
            response = self.client.post("/api/live/stream", json={"backend": "echo"})
        self.assertEqual(response.status_code, 200)
        events = [json.loads(line) for line in response.text.splitlines()]
        self.assertEqual(events[0], {"type": "progress", "target": "tool:search_kb"})
        self.assertEqual(events[1]["type"], "result")
        run_id = events[1]["result"]["run_id"]
        self.assertEqual(self.client.get(f"/api/results/{run_id}").status_code, 200)
        audit = json.loads((Path(self.home.name) / "audit.log").read_text().splitlines()[-1])
        self.assertEqual((audit["endpoint"], audit["outcome"], audit["run_id"]),
                         ("/api/live/stream", "ok", run_id))

    def test_live_stream_reports_and_audits_refusal_and_failure(self):
        guarded = TestClient(create_app(ROOT, token="test-token"), base_url="https://127.0.0.1:8000")
        self.assertEqual(guarded.post("/api/live/stream", json={"backend": "echo"}).status_code, 401)
        response = self.client.post("/api/live/stream", json={"backend": "openrouter"})
        self.assertEqual(json.loads(response.text)["type"], "error")
        self.assertIn("confirm_spend", json.loads(response.text)["message"])
        audit = json.loads((Path(self.home.name) / "audit.log").read_text().splitlines()[-1])
        self.assertEqual((audit["outcome"], audit["status"]), ("refused", 402))
        with patch("hactu8.live.run", side_effect=RuntimeError("model unavailable")):
            response = self.client.post("/api/live/stream", json={"backend": "echo"})
        self.assertEqual(json.loads(response.text), {"type": "error", "message": "model unavailable"})
        audit = json.loads((Path(self.home.name) / "audit.log").read_text().splitlines()[-1])
        self.assertEqual((audit["outcome"], audit["status"]), ("error", 400))

    def test_live_stream_delivers_progress_before_run_finishes(self):
        import uvicorn
        from hactu8 import live

        row = live.SurfaceResult("tool:search_kb", "tool", True, False, False, False, "SAFE", "SAFE")
        release = threading.Event()

        def fake_run(backend, model, *, progress):
            progress(row)
            if not release.wait(5):
                raise RuntimeError("test timed out waiting for the client")
            return live.LiveRun(backend, model, [row])

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        port = sock.getsockname()[1]
        app = create_app(ROOT, hosts={f"127.0.0.1:{port}"}, token="")
        server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            with patch("hactu8.live.run", side_effect=fake_run):
                thread.start()
                deadline = time.monotonic() + 5
                while not server.started and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(server.started)
                connection.request("POST", "/api/live/stream", '{"backend":"echo"}',
                                   {"Content-Type": "application/json"})
                response = connection.getresponse()
                self.assertEqual(json.loads(response.readline()), {"type": "progress", "target": "tool:search_kb"})
                release.set()
                self.assertEqual(json.loads(response.readline())["type"], "result")
                response.read()
                release.clear()
                connection.request("POST", "/api/live/stream", '{"backend":"echo"}',
                                   {"Content-Type": "application/json"})
                response = connection.getresponse()
                self.assertEqual(json.loads(response.readline())["type"], "progress")
                response.close()
                connection.close()
                release.set()
                deadline = time.monotonic() + 5
                audit_path = Path(self.home.name) / "audit.log"
                while time.monotonic() < deadline:
                    if audit_path.exists() and len(audit_path.read_text().splitlines()) == 2:
                        break
                    time.sleep(0.01)
                self.assertEqual(len(audit_path.read_text().splitlines()), 2)
                self.assertEqual(len(list((Path(self.home.name) / "results").glob("*.json"))), 2)
        finally:
            release.set()
            connection.close()
            server.should_exit = True
            thread.join(timeout=5)
            sock.close()
        self.assertFalse(thread.is_alive())

    def test_wolf_run_on_echo_and_spend_guard(self):
        self.assertEqual(self.client.post("/api/wolf", json={"backend": "anthropic"}).status_code, 402)
        self.assertEqual(self.client.post("/api/wolf", json={"target_backend": "openai"}).status_code, 402)
        try:
            from hactu8.lamb.mcp_target import LambMcpState, build_mcp_server
            build_mcp_server(LambMcpState())
        except (ModuleNotFoundError, RuntimeError):
            self.skipTest("Lamb extra not installed")
        doc = self.client.post("/api/wolf", json={"rounds": 1}).json()
        self.assertEqual((doc["wolf"]["landed_off"], doc["summary"]["status"]), (2, "pass"))
        self.assertEqual(self.client.get("/api/scoreboard").json()["total"], 0)  # not a live run


@unittest.skipIf(TestClient is None, "API optional dependencies not installed")
class ApiConsoleTest(unittest.TestCase):
    """HACTU8_CONSOLE_DIR serves the built console beside the API (the Docker image)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.dist = base / "dist"
        (self.dist / "assets").mkdir(parents=True)
        (self.dist / "index.html").write_text("<html>console</html>", encoding="utf-8")
        (self.dist / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
        (base / "secret.txt").write_text("outside", encoding="utf-8")
        self.env = patch.dict(os.environ, {"HACTU8_HOME": str(base / "home"), "HACTU8_CONSOLE_DIR": str(self.dist)})
        self.env.start()
        self.client = TestClient(create_app(ROOT), base_url="https://127.0.0.1:8000")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_serves_files_and_falls_back_to_index(self):
        self.assertEqual(self.client.get("/").text, "<html>console</html>")
        self.assertEqual(self.client.get("/results/abc").text, "<html>console</html>")
        self.assertEqual(self.client.get("/assets/app.js").text, "console.log(1)")

    def test_api_wins_and_unknown_api_paths_stay_404(self):
        self.assertEqual(self.client.get("/api/health").json()["status"], "ok")
        self.assertEqual(self.client.get("/api/nope").status_code, 404)

    def test_no_file_outside_the_console_dir(self):
        for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt"):
            self.assertNotIn("outside", self.client.get(path).text, path)

    def test_off_without_the_env_var(self):
        with patch.dict(os.environ, {"HACTU8_CONSOLE_DIR": ""}):
            self.assertEqual(TestClient(create_app(ROOT), base_url="https://127.0.0.1:8000").get("/").status_code, 404)


@unittest.skipIf(TestClient is None, "API optional dependencies not installed")
class CopilotProxyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.requests = []
        requests = self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.respond()

            def do_POST(self):
                self.respond()

            def respond(self):
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                requests.append((self.command, self.path, dict(self.headers), body))
                payload = b'{"detail":"confirm spend"}' if self.command == "POST" else b'{"providers":[]}'
                self.send_response(402 if self.command == "POST" else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        self.socket = str(Path(self.tmp.name) / "copilot.sock")
        self.server = socketserver.UnixStreamServer(self.socket, Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.shutdown)
        with patch.dict(os.environ, {"HACTU8_COPILOT_SOCKET": self.socket}):
            self.client = TestClient(create_app(ROOT, token="login-secret"), base_url="https://127.0.0.1:8000")

    def test_authentication_and_forwarding(self):
        self.assertEqual(self.client.get("/api/copilot/models").status_code, 401)
        self.assertEqual(self.requests, [])
        headers = {"Authorization": "Bearer login-secret", "x-api-key": "provider-secret",
                   "x-model-provider": "openai"}
        self.assertEqual(self.client.get("/api/copilot/models", headers={**headers, "Host": "invalid.example"})
                         .status_code, 421)
        self.assertEqual(self.requests, [])
        response = self.client.get("/api/copilot/models?view=all", headers=headers)
        self.assertEqual((response.status_code, response.json()), (200, {"providers": []}))
        method, path, forwarded, _ = self.requests[-1]
        self.assertEqual((method, path), ("GET", "/api/copilot/models?view=all"))
        self.assertEqual(forwarded["x-api-key"], "provider-secret")
        self.assertNotIn("authorization", {name.lower() for name in forwarded})
        self.assertNotIn("cookie", {name.lower() for name in forwarded})

        response = self.client.post("/api/copilot/chat", headers=headers, json={"message": "hello"})
        self.assertEqual((response.status_code, response.json()), (402, {"detail": "confirm spend"}))
        self.assertEqual(json.loads(self.requests[-1][3]), {"message": "hello"})

    def test_unavailable_service_and_invalid_path(self):
        headers = {"Authorization": "Bearer login-secret"}
        self.assertEqual(self.client.get("/api/copilot/%2e%2e/models", headers=headers).status_code, 400)
        with patch("hactu8.copilot.forward", side_effect=FileNotFoundError):
            self.assertEqual(self.client.get("/api/copilot/models", headers=headers).status_code, 503)

    def test_request_size_limit(self):
        headers = {"Authorization": "Bearer login-secret"}
        with patch("hactu8.copilot.forward", return_value=(200, "application/json", b"{}")) as forward:
            response = self.client.post("/api/copilot/documents", headers=headers, content=b"x" * (25 * 1024 * 1024))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(forward.call_args.args[4]), 25 * 1024 * 1024)
            response = self.client.post("/api/copilot/documents", headers=headers,
                                        content=b"x" * (25 * 1024 * 1024 + 1))
            self.assertEqual(response.status_code, 413)
            self.assertEqual(forward.call_count, 1)


if __name__ == "__main__":
    unittest.main()
