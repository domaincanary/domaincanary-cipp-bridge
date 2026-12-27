"""Run the PowerShell client against two API routes on a disposable loopback server."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[1] / "Sync-CippToDomainCanary.ps1"
TENANT = "T" * 44 + "🌐"
TENANT_ID = "11111111-2222-4333-8444-555555555555"
OTHER_ID = "11111111-2222-4333-8444-555555555556"
GROUP = f"{'T' * 44} [{TENANT_ID.replace('-', '')}]"
NAMES = [f"client{i}.example" for i in range(101)]


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def do_GET(self):
        self.server.reads.append(self.path)
        path = urlsplit(self.path)
        if path.path.startswith("/api/List"):
            if self.headers.get("Authorization") != "Bearer test-cipp":
                return self.reply(401, {})
            if path.path == "/api/ListTenants":
                return self.reply(200, [{"displayName": TENANT, "customerId": TENANT_ID, "defaultDomainName": "tenant.example"}])
            if parse_qs(path.query).get("tenantFilter") != ["tenant.example"]:
                return self.reply(400, {})
            names = NAMES + ["OLD.example", "client0.example", "tenant.onmicrosoft.com", "pending.example"]
            if path.path == "/api/ListDomains":
                return self.reply(200, [{"id": n} for n in names])
            if path.path == "/api/ListGraphRequest":
                return self.reply(200, {"Results": [{"id": n, "isVerified": n != "pending.example"} for n in names]})
        if path.path == "/api/v1/domains" and self.headers.get("Authorization") == "Bearer test-dc":
            if self.server.redirect:
                return self.reply(302, {}, {"Location": "/redirect-target"})
            return self.reply(200, {"domains": self.server.domains})
        self.reply(404, {})

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer test-dc":
            return self.reply(401, {})
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.posts.append((self.path, body))
        if self.path == "/api/v1/check":
            return self.reply(200, {"rows": [{"domain": n, "dmarcPolicy": "reject", "spf": "ok"} for n in body["domains"]]})
        if self.path != "/api/v1/domains":
            return self.reply(404, {})
        if self.server.throttled:
            self.server.throttled -= 1
            return self.reply(429, {}, {"Retry-After": "0"})
        self.server.domains.extend({"name": n, "group": body["group"]} for n in body["domains"])
        self.reply(200, {"added": body["domains"], "skipped": []})


class Bridge(unittest.TestCase):
    def setUp(self):
        self.api = ThreadingHTTPServer(("127.0.0.1", 0), Api)
        self.api.reads = []
        self.api.redirect = False
        self.api.posts = []
        self.api.throttled = 0
        self.api.domains = [{"name": "old.example", "group": None}]
        Thread(target=self.api.serve_forever, daemon=True).start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)
        self.url = f"http://127.0.0.1:{self.api.server_port}"

    def invoke(self, *args, success=True, local=True):
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(SCRIPT),
             "-DomainCanaryBaseUrl", self.url, *(["-AllowInsecureLocalhost"] if local else []), *args],
            env={**os.environ, "CIPP_ACCESS_TOKEN": "test-cipp", "DOMAINCANARY_API_KEY": "test-dc"},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25,
        )
        self.assertNotIn("test-dc", result.stdout)
        self.assertNotIn("test-cipp", result.stdout)
        self.assertEqual(result.returncode == 0, success, result.stdout)
        return result.stdout

    def test_cipp_preview_apply_and_repeat(self):
        args = ["-CippBaseUrl", self.url]
        preview = self.invoke(*args, "-WhatIf", "-CheckPosture")
        self.assertEqual(set(line for line in preview.splitlines() if line.startswith("Would add")),
                         {f"Would add [{GROUP}] {n}" for n in NAMES})
        self.assertEqual(self.api.posts, [])
        self.api.throttled = 1
        result = self.invoke(*args, "-CheckPosture")
        self.assertIn("reject", result)
        adds = [body for path, body in self.api.posts if path.endswith("/domains")]
        self.assertEqual([len(b["domains"]) for b in adds], [100, 100, 1])
        self.assertEqual(adds[0], adds[1])
        self.assertEqual({b["group"] for b in adds}, {GROUP})
        checks = [n for path, body in self.api.posts if path.endswith("/check") for n in body["domains"]]
        self.assertCountEqual(checks, NAMES + ["old.example"])
        self.api.posts.clear()
        self.invoke(*args)
        self.assertEqual(self.api.posts, [])

    def test_redirects_and_plaintext_are_refused(self):
        self.invoke("-CippBaseUrl", self.url, success=False, local=False)
        self.assertEqual(self.api.reads, [])
        self.api.redirect = True
        self.invoke("-CippBaseUrl", self.url, success=False)
        self.assertNotIn("/redirect-target", self.api.reads)
        self.assertEqual(self.api.posts, [])

    def test_same_name_on_separate_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "domains.json"
            for tenant_id, domain in [(TENANT_ID, "first.example"), (OTHER_ID, "second.example")]:
                path.write_text(json.dumps([{"tenant": TENANT, "tenantId": tenant_id,
                                             "domain": domain, "isVerified": True}]))
                self.invoke("-InputFile", str(path))
            self.assertEqual(self.api.domains[1:], [
                {"name": "first.example", "group": GROUP},
                {"name": "second.example", "group": f"{'T' * 44} [{OTHER_ID.replace('-', '')}]"},
            ])

    def test_missing_or_invalid_tenant_id_refuses_the_whole_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "domains.json"
            first = {"tenant": "One", "tenantId": TENANT_ID, "domain": "one.example", "isVerified": True}
            for invalid in [None, "tenant.example", "00000000-0000-0000-0000-000000000000"]:
                second = {"tenant": "Two", "domain": "two.example", "isVerified": True}
                if invalid is not None:
                    second["tenantId"] = invalid
                path.write_text(json.dumps([first, second]))
                self.invoke("-InputFile", str(path), success=False)
                self.assertEqual(self.api.posts, [])

    def test_exports_and_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "domains.csv"
            path.write_text(f"tenant,tenantId,domain,isVerified\nOne,{TENANT_ID},one.onmicrosoft.com,true\n"
                            f"Two,{OTHER_ID},two.example,true\nTwo,{OTHER_ID},pending.example,false\n")
            self.invoke("-InputFile", str(path), success=False, local=False)
            preview = self.invoke("-InputFile", str(path), "-IncludeOnMicrosoft", "-DryRun")
            self.assertIn(f"[One [{TENANT_ID.replace('-', '')}]] one.onmicrosoft.com", preview)
            self.assertIn(f"[Two [{OTHER_ID.replace('-', '')}]] two.example", preview)
            self.assertEqual(self.api.posts, [])
            self.api.throttled = 10
            self.invoke("-InputFile", str(path), success=False)
            self.assertEqual(len(self.api.posts), 4)
            self.api.posts.clear()
            path = path.with_suffix(".json")
            rows = [{"tenant": n, "tenantId": guid, "domain": "shared.example", "isVerified": True}
                    for n, guid in [("One", TENANT_ID), ("Two", OTHER_ID)]]
            path.write_text(json.dumps(rows))
            self.invoke("-InputFile", str(path), success=False)
            self.assertEqual(self.api.posts, [])
            path.write_text(json.dumps(rows[:1]))
            self.api.throttled = 0
            self.invoke("-InputFile", str(path))
            self.assertEqual(self.api.posts[0][1], {"group": f"One [{TENANT_ID.replace('-', '')}]", "domains": ["shared.example"]})


if __name__ == "__main__":
    unittest.main()
