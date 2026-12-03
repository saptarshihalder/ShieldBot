import hashlib
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from shieldbot.definitions import Definitions
from shieldbot.gui import Dashboard, DashboardServer


class DashboardTests(unittest.TestCase):
    def test_scan_receipts_require_the_local_session(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = b"ShieldBot dashboard signature fixture"
            root = Path(directory).resolve()
            (root / "fixture.txt").write_bytes(fixture)
            (root / "notes.txt").write_text("ordinary file", encoding="utf-8")
            pack = Definitions(json.dumps(dict(schema="shieldbot-definitions-v1", version=100, rules=[
                dict(id="test.fixture", sha256=hashlib.sha256(fixture).hexdigest(),
                     meaning="Inert fixture", source="test"),
            ])).encode())
            with (patch("shieldbot.gui.definitions.current", return_value=pack),
                  patch("shieldbot.gui.local_volumes", return_value=[root])):
                with DashboardServer(Dashboard(root)) as server:
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    try:
                        self.check_server(server, root)
                    finally:
                        server.shutdown()
                        thread.join(timeout=5)

    def check_server(self, server, root):
        def request(method, endpoint, headers=None, body=None):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                connection.request(method, endpoint, body, headers or {})
                response = connection.getresponse()
                return response.status, response.read()
            finally:
                connection.close()

        header = {"X-ShieldBot-Session": server.token}
        self.assertNotIn(server.token.encode(), request("GET", "/")[1])
        self.assertEqual(request("GET", "/api/state")[0], 404)
        self.assertEqual(request("GET", "/api/state", {**header, "Host": "example.invalid"})[0], 403)
        body = json.dumps(dict(path=str(root)))
        post = {**header, "Content-Type": "application/json"}
        self.assertEqual(request("POST", "/api/scan", {**post, "Origin": "https://example.invalid"}, body)[0], 403)
        self.assertEqual(request("POST", "/api/scan", {**post, "Origin": server.origin}, body)[0], 202)
        self.assert_complete_scan(request, header, 2, 1)
        self.assertEqual(request("POST", "/api/full", {**post, "Origin": server.origin}, "{}")[0], 202)
        self.assert_complete_scan(request, header, 4, 2)

    def assert_complete_scan(self, request, header, files, matches):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status, payload = request("GET", "/api/state", header)
            self.assertEqual(status, 200)
            state = json.loads(payload)
            if not state["jobs"]:
                break
            time.sleep(.02)
        else:
            self.fail("scan did not finish")
        self.assertEqual(state["counts"]["files"], files)
        self.assertEqual(state["counts"]["matches"], matches)
        signatures = [event["signatures"] for event in state["events"] if event["type"] == "match"]
        self.assertEqual(signatures, [["test.fixture"]] * matches)
