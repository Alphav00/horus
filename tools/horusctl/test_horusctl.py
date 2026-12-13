#!/usr/bin/env python3
"""Tests for horusctl. They use a local HTTP server; no network, no real token."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import horusctl  # noqa: E402

CID = "0123456789abcdef0123456789abcdef.access"
SECRET = "cfast_" + "A" * 48
TOKEN = "a" * 28


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _Handler)
        self.routes: dict[str, tuple[int, dict, bytes]] = {}
        self.records: list[dict] = []


class _Handler(BaseHTTPRequestHandler):
    def _handle(self):
        parts = urlsplit(self.path)
        self.server.records.append({
            "method": self.command,
            "path": parts.path,
            "query": parts.query,
            "headers": dict(self.headers),
        })
        status, headers, body = self.server.routes.get(
            parts.path, (404, {"Content-Type": "text/plain"}, b"not found")
        )
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _handle
    do_HEAD = _handle

    def log_message(self, *args):
        pass


def header(record: dict, name: str) -> str | None:
    for key, value in record["headers"].items():
        if key.lower() == name.lower():
            return value
    return None


class HorusctlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _Server(("127.0.0.1", 0))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.routes.clear()
        self.server.records.clear()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.addCleanup(self.tmpdir.cleanup)
        self.base = f"http://127.0.0.1:{self.port}"
        self.audit = self.tmp / "audit.jsonl"
        patcher = mock.patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in (horusctl.ENV_ID, horusctl.ENV_SECRET):
            os.environ.pop(key, None)

    def cred_file(self, *, mode=0o600, client_id=CID, secret=SECRET) -> Path:
        path = self.tmp / "access.env"
        path.write_text(f"{horusctl.ENV_ID}={client_id}\n{horusctl.ENV_SECRET}={secret}\n")
        os.chmod(path, mode)
        return path

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = horusctl.main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def common(self):
        return ["--base-url", self.base, "--allow-http", "--audit-log", str(self.audit)]

    def route(self, path, status=200, body=b"", headers=None, *, obj=None):
        if obj is not None:
            body = json.dumps(obj).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        self.server.routes[path] = (status, headers or {}, body)

    def chart(self, *, seq=1386, exp=None, light="GpFl3W"):
        return {
            "gate": {"seq": seq, "exp": int(time.time()) + 600 if exp is None else exp},
            "character": {"light": light},
        }

    def mint_body(self, guest="alice"):
        now = int(time.time())
        return {
            "guest": guest,
            "seq": 1386,
            "light": "GpFl3W",
            "iat": now,
            "not_after": now + 120,
            "token": TOKEN,
            "url": f"https://horus.pathofphi.com/converge?g={guest}&t={TOKEN}",
            "braille": "braille-here",
        }

    # --- status -----------------------------------------------------------

    def test_status_live(self):
        self.route("/.well-known/horus.json", obj=self.chart())
        code, out, err = self.run_cli("status", *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn("1386", out)
        self.assertIn("GpFl3W", out)
        lines = self.audit.read_text().splitlines()
        self.assertEqual(json.loads(lines[0])["action"], "status")

    def test_status_expired(self):
        self.route("/.well-known/horus.json", obj=self.chart(exp=int(time.time()) - 5))
        code, out, _ = self.run_cli("status", *self.common())
        self.assertEqual(code, 4)
        self.assertIn("expired", out)

    def test_status_bad_shape(self):
        self.route("/.well-known/horus.json", obj={"gate": {"seq": 0, "exp": 1}, "character": {"light": "X"}})
        code, _, err = self.run_cli("status", *self.common())
        self.assertEqual(code, 4)
        self.assertIn("gate.seq", err)

    # --- credentials ------------------------------------------------------

    def test_env_credentials_are_sent(self):
        os.environ[horusctl.ENV_ID] = CID
        os.environ[horusctl.ENV_SECRET] = SECRET
        self.route("/converge/mint", obj=self.mint_body())
        code, out, err = self.run_cli("mint", "alice", *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn(TOKEN, out)
        self.assertEqual(len(self.server.records), 1)
        record = self.server.records[0]
        self.assertEqual(header(record, "CF-Access-Client-Id"), CID)
        self.assertEqual(header(record, "CF-Access-Client-Secret"), SECRET)
        self.assertIsNone(header(record, "Cookie"))
        self.assertIsNone(header(record, "Authorization"))
        self.assertEqual(record["method"], "GET")

    def test_file_credentials_are_sent(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        self.assertEqual(header(self.server.records[0], "CF-Access-Client-Secret"), SECRET)

    def test_both_sources_refused(self):
        os.environ[horusctl.ENV_ID] = CID
        os.environ[horusctl.ENV_SECRET] = SECRET
        path = self.cred_file()
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("not both", err)
        self.assertEqual(self.server.records, [])

    def test_world_readable_file_refused(self):
        path = self.cred_file(mode=0o644)
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("0600", err)
        self.assertEqual(self.server.records, [])

    def test_symlink_file_refused(self):
        path = self.cred_file()
        link = self.tmp / "link.env"
        os.symlink(path, link)
        code, _, err = self.run_cli("mint", "alice", "--token-file", link, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("symlink", err)
        self.assertEqual(self.server.records, [])

    def test_missing_secret_refused(self):
        os.environ[horusctl.ENV_ID] = CID
        code, _, err = self.run_cli("mint", "alice", *self.common())
        self.assertEqual(code, 1)
        self.assertIn("both", err)

    def test_bad_client_id_refused(self):
        path = self.cred_file(client_id="not-an-access-id")
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("client id", err)

    def test_bad_secret_refused(self):
        path = self.cred_file(secret="z" * 64)
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("client secret", err)

    def test_quoted_value_refused(self):
        path = self.tmp / "access.env"
        path.write_text(f'{horusctl.ENV_ID}={CID}\n{horusctl.ENV_SECRET}="{SECRET}"\n')
        os.chmod(path, 0o600)
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("quote", err)

    def test_repeated_key_refused(self):
        path = self.tmp / "access.env"
        path.write_text(f"{horusctl.ENV_ID}={CID}\n{horusctl.ENV_SECRET}={SECRET}\n{horusctl.ENV_SECRET}={SECRET}\n")
        os.chmod(path, 0o600)
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("repeats", err)

    def test_repr_is_redacted(self):
        creds = horusctl.Credentials(CID, SECRET)
        text = repr(creds) + str(creds)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(CID, text)

    def test_secret_never_printed_or_audited(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        code, out, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        self.assertNotIn(SECRET, out + err)
        self.assertNotIn(CID, out + err)
        log = self.audit.read_text()
        self.assertNotIn(SECRET, log)
        self.assertNotIn(CID, log)
        self.assertNotIn(TOKEN, log)
        line = json.loads(log.splitlines()[0])
        self.assertEqual(line["action"], "mint")
        self.assertEqual(line["target"], "alice")
        self.assertTrue(line["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(self.audit).st_mode), 0o600)

    # --- Access failures --------------------------------------------------

    def test_redirect_to_login_is_rejected(self):
        path = self.cred_file()
        self.route("/converge/mint", status=302, headers={
            "Location": "https://phi-agents.cloudflareaccess.com/cdn-cgi/access/login/x",
        })
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 2)
        self.assertIn("did not accept", err)
        self.assertEqual(len(self.server.records), 1, "a redirect must not be followed")
        self.assertNotIn(SECRET, err)

    def test_redirect_to_other_host_is_refused(self):
        path = self.cred_file()
        self.route("/converge/mint", status=302, headers={"Location": "https://evil.example/x"})
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("refusing redirect", err)
        self.assertEqual(len(self.server.records), 1)

    def test_401_is_rejected(self):
        path = self.cred_file()
        self.route("/converge/mint", status=401, body=b"{}")
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 2)
        self.assertIn("401", err)
        self.assertNotIn(SECRET, err)

    def test_server_error_does_not_leak_secret(self):
        path = self.cred_file()
        self.route("/converge/mint", status=500, body=b"boom")
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("500", err)
        self.assertNotIn(SECRET, err)

    # --- URL policy -------------------------------------------------------

    def test_foreign_host_is_refused_before_any_request(self):
        code, _, err = self.run_cli(
            "get", "https://evil.example/x", "--token-file", "/nonexistent", "--no-audit"
        )
        self.assertEqual(code, 1)
        self.assertIn("not allowed", err)
        self.assertEqual(self.server.records, [])

    def test_control_character_in_url_is_refused(self):
        code, _, err = self.run_cli(
            "get", "https://horus.pathofphi.com/\x1b[31m", "--token-file", "/nonexistent", "--no-audit"
        )
        self.assertEqual(code, 1)
        self.assertIn("control", err)

    def test_plain_http_to_remote_is_refused(self):
        code, _, err = self.run_cli(
            "get", "http://horus.pathofphi.com/", "--token-file", "/nonexistent", "--no-audit"
        )
        self.assertEqual(code, 1)
        self.assertIn("https", err)

    def test_allow_host_is_exact(self):
        path = self.cred_file()
        code, _, err = self.run_cli(
            "get", "https://sub.horus.pathofphi.com/", "--token-file", path,
            "--allow-host", "horus.pathofphi.com", "--no-audit",
        )
        self.assertEqual(code, 1)
        self.assertIn("not allowed", err)

    # --- mint and verify --------------------------------------------------

    def test_mint_bad_guest_is_refused_locally(self):
        os.environ[horusctl.ENV_ID] = CID
        os.environ[horusctl.ENV_SECRET] = SECRET
        code, _, err = self.run_cli("mint", "../alice", *self.common())
        self.assertEqual(code, 1)
        self.assertIn("guest", err)
        self.assertEqual(self.server.records, [])

    def test_mint_no_light_is_reported(self):
        path = self.cred_file()
        self.route("/converge/mint", status=409, obj={"error": "no_light"})
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("409", err)
        self.assertIn("no_light", err)

    def test_mint_bad_token_shape_is_refused(self):
        path = self.cred_file()
        body = self.mint_body()
        body["token"] = "z" * 28
        self.route("/converge/mint", obj=body)
        code, _, err = self.run_cli("mint", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("token", err)

    def test_verify_ok(self):
        self.route("/converge", obj={
            "status": "converged", "guest": "alice", "seq": 1386,
            "light": "GpFl3W", "seconds_left": 91,
        })
        code, out, err = self.run_cli("verify", "alice", TOKEN, *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn("converged", out)
        self.assertIn("91", out)

    def test_verify_stale_is_reported(self):
        self.route("/converge", status=410, obj={"error": "gone"})
        code, _, err = self.run_cli("verify", "alice", TOKEN, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("stale", err)

    def test_verify_bad_token_is_refused_locally(self):
        code, _, err = self.run_cli("verify", "alice", "not-a-pass", *self.common())
        self.assertEqual(code, 1)
        self.assertIn("28", err)
        self.assertEqual(self.server.records, [])

    # --- drill ------------------------------------------------------------

    def test_drill_good_pass(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        self.route("/converge", obj={
            "status": "converged", "guest": "alice", "seq": 1386,
            "light": "GpFl3W", "seconds_left": 91,
        })
        code, out, err = self.run_cli("drill", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn("drill ok", out)
        self.assertIn("mint 200", out)
        self.assertIn("verify 200", out)
        self.assertIn("91", out)
        self.assertEqual(
            [record["path"] for record in self.server.records],
            ["/converge/mint", "/converge"],
        )
        verify = self.server.records[1]
        self.assertIn("g=alice", verify["query"])
        self.assertIn(f"t={TOKEN}", verify["query"])
        self.assertIsNone(header(verify, "CF-Access-Client-Secret"))
        line = json.loads(self.audit.read_text().splitlines()[-1])
        self.assertEqual(line["action"], "drill")
        self.assertTrue(line["ok"])
        self.assertEqual(line["stage"], "verify")
        self.assertEqual(line["seq"], 1386)

    def test_drill_does_not_print_or_audit_the_pass(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        self.route("/converge", obj={
            "status": "converged", "guest": "alice", "seq": 1386, "light": "GpFl3W",
        })
        code, out, err = self.run_cli("drill", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        log = self.audit.read_text()
        self.assertNotIn(TOKEN, out + err + log)
        self.assertNotIn(SECRET, out + err + log)

    def test_drill_json_is_token_free(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        self.route("/converge", obj={
            "status": "converged", "guest": "alice", "seq": 1386, "light": "GpFl3W",
        })
        code, out, err = self.run_cli("drill", "alice", "--token-file", path, "--json", *self.common())
        self.assertEqual(code, 0, err)
        obj = json.loads(out)
        self.assertEqual(obj["verify_status"], 200)
        self.assertEqual(obj["guest"], "alice")
        self.assertNotIn("token", obj)

    def test_drill_stale_pass_fails_loudly(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        self.route("/converge", status=410, obj={"error": "gone"})
        code, _, err = self.run_cli("drill", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("stale", err)
        self.assertIn("mint worked", err)
        self.assertEqual(len(self.server.records), 2)
        line = json.loads(self.audit.read_text().splitlines()[-1])
        self.assertEqual(line["action"], "drill")
        self.assertFalse(line["ok"])
        self.assertEqual(line["stage"], "verify")
        self.assertEqual(line["status"], 410)

    def test_drill_mint_rejected_stops_before_verify(self):
        path = self.cred_file()
        self.route("/converge/mint", status=302, headers={
            "Location": "https://phi-agents.cloudflareaccess.com/cdn-cgi/access/login/x",
        })
        code, _, err = self.run_cli("drill", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 2)
        self.assertIn("did not accept", err)
        self.assertEqual(len(self.server.records), 1)
        self.assertEqual(self.server.records[0]["path"], "/converge/mint")
        line = json.loads(self.audit.read_text().splitlines()[-1])
        self.assertFalse(line["ok"])
        self.assertEqual(line["stage"], "mint")
        self.assertEqual(line["status"], 302)

    def test_drill_verify_error_is_reported(self):
        path = self.cred_file()
        self.route("/converge/mint", obj=self.mint_body())
        self.route("/converge", status=500, body=b"boom")
        code, _, err = self.run_cli("drill", "alice", "--token-file", path, *self.common())
        self.assertEqual(code, 4)
        self.assertIn("500", err)
        self.assertIn("mint worked", err)

    def test_drill_bad_guest_is_refused_locally(self):
        path = self.cred_file()
        code, _, err = self.run_cli("drill", "../alice", "--token-file", path, *self.common())
        self.assertEqual(code, 1)
        self.assertIn("guest", err)
        self.assertEqual(self.server.records, [])

    # --- get --------------------------------------------------------------

    def test_get_local_with_allow_http(self):
        path = self.cred_file()
        self.route("/panel", body=b"<h1>panel</h1>", headers={"Content-Type": "text/html"})
        code, out, err = self.run_cli(
            "get", f"{self.base}/panel", "--token-file", path, "--allow-http", "--no-audit"
        )
        self.assertEqual(code, 0, err)
        self.assertIn("panel", out)
        self.assertEqual(header(self.server.records[0], "CF-Access-Client-Secret"), SECRET)

    def test_get_writes_0600_file(self):
        path = self.cred_file()
        out_path = self.tmp / "panel.html"
        self.route("/panel", body=b"body", headers={"Content-Type": "text/html"})
        code, _, err = self.run_cli(
            "get", f"{self.base}/panel", "--out", out_path,
            "--token-file", path, "--allow-http", "--no-audit",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out_path.read_bytes(), b"body")
        self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)

    def test_get_refuses_to_overwrite(self):
        path = self.cred_file()
        out_path = self.tmp / "panel.html"
        out_path.write_bytes(b"old")
        self.route("/panel", body=b"new")
        code, _, err = self.run_cli(
            "get", f"{self.base}/panel", "--out", out_path,
            "--token-file", path, "--allow-http", "--no-audit",
        )
        self.assertEqual(code, 1)
        self.assertIn("exists", err)
        self.assertEqual(out_path.read_bytes(), b"old")
        self.assertEqual(self.server.records, [])

    def test_get_body_cap(self):
        path = self.cred_file()
        self.route("/big", body=b"x" * (horusctl.MAX_GET + 1))
        code, _, err = self.run_cli(
            "get", f"{self.base}/big", "--token-file", path, "--allow-http", "--no-audit"
        )
        self.assertEqual(code, 4)
        self.assertIn("limit", err)

    # --- doctor -----------------------------------------------------------

    def test_doctor_offline_does_not_connect(self):
        path = self.cred_file()
        code, out, err = self.run_cli("doctor", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn("skipped", out)
        self.assertEqual(self.server.records, [])

    def test_doctor_online_accepts_405(self):
        path = self.cred_file()
        self.route("/converge/mint", status=405, body=b"")
        code, out, err = self.run_cli("doctor", "--online", "--token-file", path, *self.common())
        self.assertEqual(code, 0, err)
        self.assertIn("accepted", out)
        self.assertEqual(self.server.records[0]["method"], "HEAD")

    def test_doctor_online_rejects_redirect(self):
        path = self.cred_file()
        self.route("/converge/mint", status=302, headers={
            "Location": "https://phi-agents.cloudflareaccess.com/x",
        })
        code, _, err = self.run_cli("doctor", "--online", "--token-file", path, *self.common())
        self.assertEqual(code, 2)
        self.assertIn("did not accept", err)
        self.assertEqual(len(self.server.records), 1)


if __name__ == "__main__":
    unittest.main()
