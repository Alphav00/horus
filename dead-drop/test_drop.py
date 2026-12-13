"""Offline tests for drop.py. A fake Discord stands in for the network.

Run: cd dead-drop && python3 -m unittest test_drop -v
"""
import io
import json
import re
import unittest
import urllib.parse

import drop

BOT = "ZmFrZS10ZXN0LXRva2Vu.FAKEXX.fake_test_token_not_real_00000"  # fake, token-shaped
HOOK_B = ("https://discord.com/api/webhooks/111/" + "tokB" * 10)
HOOK_A = ("https://discord.com/api/webhooks/222/" + "tokA" * 10)
HOOK_LOG = ("https://discord.com/api/webhooks/333/" + "tokL" * 10)
ENV = {"DROP_BOT_TOKEN": BOT, "DROP_WEBHOOK_BOB": HOOK_B, "DROP_WEBHOOK_ALICE": HOOK_A}
SECRETS = (BOT, HOOK_B.rsplit("/", 1)[1], HOOK_A.rsplit("/", 1)[1], HOOK_LOG.rsplit("/", 1)[1])


class FakeDiscord:
    """Just enough of the Discord REST API for drop.py."""

    def __init__(self):
        self.webhooks = {"111": ("tokB" * 10, "9001"), "222": ("tokA" * 10, "9002"),
                         "333": ("tokL" * 10, "9003")}
        self.messages = {"9001": [], "9002": [], "9003": []}
        self.files = {}
        self.next_id = 1000
        self.calls = []
        self.rate_limit_next = 0
        self.content_intent = True     # False: Discord blanks content, attachments, embeds
        self.reaction_fail = {}        # message id -> (status, discord code)
        self.cdn_fail_next = 0         # next N CDN fetches answer 503

    def _new_id(self):
        self.next_id += 1
        return str(self.next_id)

    def send(self, method, url, headers, data):
        self.calls.append((method, url, headers, data))
        if self.rate_limit_next:
            self.rate_limit_next -= 1
            return 429, {}, json.dumps({"retry_after": 0.01}).encode()
        u = urllib.parse.urlsplit(url)
        path = u.path
        if url.startswith("https://cdn.example/"):
            if self.cdn_fail_next:
                self.cdn_fail_next -= 1
                return 503, {}, b""
            return 200, {}, self.files[url]
        m = re.match(r"^/api/v10/webhooks/(\d+)/([^/]+)$", path)
        if m:
            wid, tok = m.groups()
            if wid not in self.webhooks or self.webhooks[wid][0] != tok:
                return 401, {}, b'{"code": 50027}'
            channel = self.webhooks[wid][1]
            if method == "GET":
                return 200, {}, json.dumps({"id": wid, "channel_id": channel}).encode()
            ctype = headers.get("Content-Type", "")
            msg = {"id": self._new_id(), "type": 0, "webhook_id": wid, "reactions": [], "attachments": []}
            if ctype.startswith("application/json"):
                msg["content"] = json.loads(data)["content"]
            else:
                boundary = ctype.split("boundary=")[1]
                parts = data.split(("--" + boundary).encode())
                if b'name="payload_json"' not in parts[1] or b'name="files[0]"' not in parts[2]:
                    return 400, {}, json.dumps({"code": 50035}).encode()
                payload = json.loads(parts[1].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0])
                filebytes = parts[2].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
                msg["content"] = payload["content"]
                furl = f"https://cdn.example/{msg['id']}/envelope.json"
                self.files[furl] = filebytes
                msg["attachments"] = [{"filename": "envelope.json", "url": furl, "size": len(filebytes)}]
            self.messages[channel].append(msg)
            return 200, {}, json.dumps(msg).encode()
        if headers.get("Authorization") != "Bot " + BOT:
            return 401, {}, b'{"code": 0}'
        m = re.match(r"^/api/v10/channels/(\d+)/messages$", path)
        if m and method == "GET":
            q = urllib.parse.parse_qs(u.query)
            limit = int(q["limit"][0])
            before = int(q.get("before", ["99999999"])[0])
            msgs = sorted((x for x in self.messages[m.group(1)] if int(x["id"]) < before),
                          key=lambda x: -int(x["id"]))[:limit]
            if not self.content_intent:
                msgs = [{**x, "content": "", "attachments": [], "embeds": []} for x in msgs]
            return 200, {}, json.dumps(msgs).encode()
        m = re.match(r"^/api/v10/channels/(\d+)/messages/(\d+)/reactions/([^/]+)/@me$", path)
        if m and method == "PUT":
            ch, mid, emoji = m.groups()
            emoji = urllib.parse.unquote(emoji)
            if mid in self.reaction_fail:
                st, code = self.reaction_fail[mid]
                return st, {}, json.dumps({"code": code}).encode()
            for x in self.messages[ch]:
                if x["id"] == mid:
                    x["reactions"].append({"me": True, "emoji": {"name": emoji}, "count": 1})
                    return 204, {}, b""
            return 404, {}, b'{"code": 10008}'
        return 404, {}, b'{"code": 0}'


def run(argv, env=None, fake=None, body=None, tmpdir=None):
    fake = fake or FakeDiscord()
    http = drop.Http(sleep=lambda s: None)
    http.send = fake.send
    out, err = io.StringIO(), io.StringIO()
    code = drop.main(argv, environ=dict(ENV if env is None else env), http=http, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), fake


class Base(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def file(self, text, name="msg.txt"):
        path = f"{self.tmp.name}/{name}"
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def lines(self, out):
        return [json.loads(x) for x in out.splitlines() if x.strip()]

    def assertNoSecrets(self, *texts):
        for t in texts:
            for s in SECRETS:
                self.assertNotIn(s, t)


class EnvelopeTests(unittest.TestCase):
    def test_round_trip(self):
        env = drop.make_envelope("alice", "bob", "hello é", ts="2026-12-13T00:00:00Z")
        got, reason = drop.check_envelope(drop.canonical(env), "bob")
        self.assertIsNone(reason)
        self.assertEqual(got, env)

    def test_canonical_is_stable(self):
        a = drop.canonical({"to": "b", "from": "a"})
        self.assertEqual(a, '{"from":"a","to":"b"}')

    def test_rejections(self):
        good = drop.make_envelope("alice", "bob", "hi")
        cases = {
            "not JSON": "{oops",
            "not a JSON object": "[1]",
            "wrong keys": drop.canonical({**good, "extra": "x"}),
            "a field is not a string": drop.canonical({**good, "ts": 5}),
            "addressed to": drop.canonical({**good, "to": "carol"}),
            "bad sender name": drop.canonical({**good, "from": "Chi!"}),
            "sha256 does not match body": drop.canonical({**good, "body": "hi!"}),
        }
        for want, text in cases.items():
            env, reason = drop.check_envelope(text, "bob")
            self.assertIsNone(env, want)
            self.assertIn(want, reason)


class SendReadTests(Base):
    def test_done_when_send_read_once(self):
        # DONE WHEN 1 + 2: A sends, it lands in #drop-bob with a valid hash;
        # bob reads it once, it is marked, and a second read lists nothing.
        code, out, err, fake = run(["send", "bob", self.file("meet at dawn"), "--from", "alice"])
        self.assertEqual(code, 0, err)
        sent = self.lines(out)[0]
        self.assertEqual(sent["status"], "SENT")
        posted = fake.messages["9001"][0]["content"]
        env = json.loads(posted[len("```json\n"):-len("\n```")])
        self.assertEqual(env["sha256"], drop.sha256_hex("meet at dawn"))

        code, out, err, fake = run(["read", "bob"], fake=fake)
        self.assertEqual(code, 0, err)
        got = self.lines(out)
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["status"], got[0]["from"], got[0]["body"]), ("OK", "alice", "meet at dawn"))

        code, out, err, fake = run(["read", "bob"], fake=fake)
        self.assertEqual((code, out), (0, ""))

    def test_done_when_tampered_rejected(self):
        # DONE WHEN 3: a message whose body was changed is rejected, once.
        code, out, err, fake = run(["send", "bob", self.file("pay 10"), "--from", "alice"])
        msg = fake.messages["9001"][0]
        msg["content"] = msg["content"].replace("pay 10", "pay 99")
        code, out, err, fake = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_REJECTED)
        got = self.lines(out)
        self.assertEqual(got[0]["status"], "REJECTED")
        self.assertIn("sha256", got[0]["reason"])
        self.assertNotIn("body", got[0])
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual((code, out), (0, ""))

    def test_truncated_body_rejected(self):
        run_ = run(["send", "bob", self.file("a long message"), "--from", "alice"])
        fake = run_[3]
        msg = fake.messages["9001"][0]
        msg["content"] = msg["content"].replace("a long message", "a long")
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["status"], "REJECTED")

    def test_wrong_recipient_rejected(self):
        code, out, err, fake = run(["send", "bob", self.file("x"), "--from", "alice"])
        msg = fake.messages["9001"][0]
        msg["content"] = msg["content"].replace('"to":"bob"', '"to":"eve"')
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertIn("addressed to", self.lines(out)[0]["reason"])

    def test_non_webhook_message_rejected(self):
        fake = FakeDiscord()
        env = drop.canonical(drop.make_envelope("alice", "bob", "x"))
        fake.messages["9001"].append({"id": "50", "content": "```json\n" + env + "\n```", "reactions": []})
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertIn("webhook", self.lines(out)[0]["reason"])

    def test_chatter_rejected_not_crash(self):
        fake = FakeDiscord()
        fake.messages["9001"].append({"id": "51", "content": "hello humans", "reactions": [],
                                      "webhook_id": "111"})
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["reason"], "no envelope found")

    def test_large_body_goes_as_file(self):
        body = "x" * 5000
        code, out, err, fake = run(["send", "bob", self.file(body), "--from", "alice"])
        self.assertEqual(code, 0, err)
        msg = fake.messages["9001"][0]
        self.assertEqual(msg["content"], "envelope attached")
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["body"], body)

    def test_boundary_2000(self):
        # Fenced content of exactly 2000 chars goes inline; one more goes as a file.
        overhead = len("```json\n" + drop.canonical(drop.make_envelope("alice", "bob", "")) + "\n```")
        for extra, inline in ((0, True), (1, False)):
            fake = FakeDiscord()
            body = "y" * (2000 - overhead + extra)
            run(["send", "bob", self.file(body), "--from", "alice"], fake=fake)
            self.assertEqual(fake.messages["9001"][0]["content"].startswith("```json"), inline)

    def test_order_oldest_first_and_paging(self):
        fake = FakeDiscord()
        for i in range(130):
            run(["send", "bob", self.file(f"m{i}"), "--from", "alice"], fake=fake)
        code, out, _, _ = run(["read", "bob"], fake=fake)
        bodies = [x["body"] for x in self.lines(out)]
        self.assertEqual(bodies, [f"m{i}" for i in range(130)])

    def test_channel_override_skips_lookup(self):
        fake = FakeDiscord()
        env = {"DROP_BOT_TOKEN": BOT, "DROP_CHANNEL_BOB": "9001"}
        code, out, err, fake = run(["read", "bob"], env=env, fake=fake)
        self.assertEqual(code, 0, err)
        self.assertFalse(any("/webhooks/" in c[1] for c in fake.calls))

    def test_log_channel(self):
        env = {**ENV, "DROP_WEBHOOK_LOG": HOOK_LOG}
        code, out, err, fake = run(["send", "bob", self.file("logged"), "--from", "alice"], env=env)
        self.assertEqual(code, 0, err)
        log = fake.messages["9003"][0]["content"]
        self.assertIn('"event":"send"', log)
        self.assertNotIn("logged", log.replace('"event"', ""))  # body never goes to the log

    def test_no_mentions_and_username(self):
        code, out, err, fake = run(["send", "bob", self.file("@everyone hi"), "--from", "alice"])
        payload = json.loads(fake.calls[0][3])
        self.assertEqual(payload["allowed_mentions"], {"parse": []})
        self.assertEqual(payload["username"], "drop:alice")

    def test_rate_limit_retry(self):
        fake = FakeDiscord()
        fake.rate_limit_next = 2
        code, out, err, fake = run(["send", "bob", self.file("x"), "--from", "alice"], fake=fake)
        self.assertEqual(code, 0, err)

    def test_wait_true(self):
        code, out, err, fake = run(["send", "bob", self.file("x"), "--from", "alice"])
        self.assertTrue(fake.calls[0][1].endswith("?wait=true"))


class ReviewFixTests(Base):
    """Fixes for review findings 1-4 and 10-12 (review.md, 2026-12-13)."""

    def send(self, fake, body="hi", to="bob"):
        code, out, err, _ = run(["send", to, self.file(body), "--from", "alice"], fake=fake)
        self.assertEqual(code, 0, err)

    def test_intent_off_aborts_without_marking(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.content_intent = False
        code, out, err, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_CONFIG)
        self.assertIn("Message Content intent", err)
        self.assertEqual(fake.messages["9001"][0]["reactions"], [])
        fake.content_intent = True                      # turned on later: nothing lost
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["body"], "hi")

    def test_failed_reaction_does_not_wedge(self):
        fake = FakeDiscord()
        for b in ("first", "second"):
            self.send(fake, b)
        first = fake.messages["9001"][0]["id"]
        fake.reaction_fail[first] = (400, 30010)        # 20-reaction limit
        code, out, err, _ = run(["read", "bob"], fake=fake)
        got = self.lines(out)
        self.assertEqual([g["body"] for g in got], ["first", "second"])
        self.assertIn("30010", got[0]["unmarked"])
        self.assertNotIn("unmarked", got[1])
        code, out, _, _ = run(["read", "bob"], fake=fake)   # first shows again, second does not
        self.assertEqual([g["body"] for g in self.lines(out)], ["first"])

    def test_deleted_between_list_and_mark(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.reaction_fail[fake.messages["9001"][0]["id"]] = (404, 10008)
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_PARTIAL)   # printed, not marked
        self.assertEqual(self.lines(out)[0]["status"], "OK")

    def test_server_error_on_mark_stops_after_printing(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.reaction_fail[fake.messages["9001"][0]["id"]] = (500, 0)
        code, out, err, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertEqual(self.lines(out)[0]["body"], "hi")   # printed before the failure

    def test_system_messages_skipped(self):
        fake = FakeDiscord()
        fake.messages["9001"].append({"id": "60", "type": 6, "content": "", "reactions": []})
        self.send(fake)
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual([g["status"] for g in self.lines(out)], ["OK"])
        self.assertEqual(fake.messages["9001"][0]["reactions"], [])

    def test_cdn_failure_leaves_message_for_next_read(self):
        fake = FakeDiscord()
        self.send(fake, "z" * 5000)
        fake.cdn_fail_next = 10
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["status"], "SKIPPED")
        self.assertEqual(fake.messages["9001"][0]["reactions"], [])
        fake.cdn_fail_next = 0
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(self.lines(out)[0]["body"], "z" * 5000)

    def test_log_failure_is_a_warning_not_a_failed_send(self):
        env = {**ENV, "DROP_WEBHOOK_LOG": "https://discord.com/api/webhooks/333/" + "bad" * 10}
        code, out, err, fake = run(["send", "bob", self.file("x"), "--from", "alice"], env=env)
        self.assertEqual(code, 0)
        self.assertEqual(self.lines(out)[0]["status"], "SENT")
        self.assertIn("warning", err)
        self.assertEqual(len(fake.messages["9001"]), 1)

    def test_bad_log_url_checked_before_posting(self):
        env = {**ENV, "DROP_WEBHOOK_LOG": "not a url"}
        code, out, err, fake = run(["send", "bob", self.file("x"), "--from", "alice"], env=env)
        self.assertEqual(code, drop.EXIT_CONFIG)
        self.assertEqual(fake.messages["9001"], [])

    def test_other_webhook_rejected(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.messages["9001"][0]["webhook_id"] = "999"
        code, out, _, _ = run(["read", "bob"], fake=fake)
        self.assertIn("different webhook", self.lines(out)[0]["reason"])

    def test_bad_ts_rejected(self):
        env = {**drop.make_envelope("alice", "bob", "x"), "ts": "lol"}
        self.assertEqual(drop.check_envelope(drop.canonical(env), "bob")[1], "bad ts")

    def test_poll_only_message_does_not_trip_intent_check(self):
        fake = FakeDiscord()
        fake.messages["9001"].append({"id": "70", "type": 0, "webhook_id": "111", "content": "",
                                      "attachments": [], "poll": {"question": {"text": "?"}},
                                      "reactions": []})
        self.send(fake)
        code, out, err, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_REJECTED, err)
        self.assertEqual([g["status"] for g in self.lines(out)], ["REJECTED", "OK"])

    def test_missing_permission_on_mark_is_fatal(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.reaction_fail[fake.messages["9001"][0]["id"]] = (403, 50013)
        code, out, err, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertIn("50013", err)

    def test_partial_exit_code(self):
        fake = FakeDiscord()
        self.send(fake)
        fake.reaction_fail[fake.messages["9001"][0]["id"]] = (400, 30010)
        code, _, _, _ = run(["read", "bob"], fake=fake)
        self.assertEqual(code, drop.EXIT_PARTIAL)

    def test_trailing_newline_name_refused(self):
        code, _, _, _ = run(["send", "bob\n", self.file("x"), "--from", "alice"])
        self.assertEqual(code, drop.EXIT_USAGE)

    def test_real_http_send_network_error_redacted(self):
        # Runs the real Http.send except-branch with secrets inside the error.
        import urllib.error
        import urllib.request
        orig = urllib.request.urlopen

        def boom(*a, **k):
            raise urllib.error.URLError("cannot reach " + HOOK_B + " token " + BOT)
        urllib.request.urlopen = boom
        try:
            out, err = io.StringIO(), io.StringIO()
            code = drop.main(["send", "bob", self.file("x"), "--from", "alice"], environ=dict(ENV),
                             http=drop.Http(sleep=lambda s: None), out=out, err=err)
        finally:
            urllib.request.urlopen = orig
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertIn("network error", err.getvalue())
        self.assertNoSecrets(out.getvalue(), err.getvalue())

    def test_bare_token_redacted(self):
        drop.remember_secrets(ENV)
        text = "tok " + HOOK_B.rsplit("/", 1)[1] + " and discord.com/api/v10/webhooks/1/abc"
        self.assertNoSecrets(drop.redact(text))
        self.assertNotIn("webhooks/1/abc", drop.redact(text))

    def test_unexpected_exception_no_traceback(self):
        fake = FakeDiscord()

        def broken(*a):
            raise RuntimeError("secret " + BOT)
        fake.send = broken
        code, out, err, _ = run(["send", "bob", self.file("x"), "--from", "alice"], fake=fake)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertEqual(err, "drop: internal error: RuntimeError\n")

    def test_long_rate_limit_fails_fast(self):
        slept = []
        http = drop.Http(sleep=slept.append)
        http.send = lambda m, u, h, d: (429, {}, json.dumps({"retry_after": 900}).encode())
        err = io.StringIO()
        code = drop.main(["send", "bob", self.file("x"), "--from", "alice"], environ=dict(ENV),
                         http=http, out=io.StringIO(), err=err)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertEqual(slept, [])
        self.assertIn("rate limited for 900 s", err.getvalue())

    def test_discord_in_agent_name_refused(self):
        for name in ("discord-relay", "my-clyde"):
            code, _, _, _ = run(["send", name, self.file("x"), "--from", "alice"])
            self.assertEqual(code, drop.EXIT_USAGE, name)

    def test_oversize_envelope_refused_before_post(self):
        code, out, err, fake = run(["send", "bob", self.file('"' * 1_000_000), "--from", "alice"])
        self.assertEqual(code, drop.EXIT_USAGE)
        self.assertEqual(fake.calls, [])


class ConfigAndSecretTests(Base):
    def test_missing_env_names_key_not_value(self):
        code, out, err, _ = run(["send", "bob", self.file("x"), "--from", "alice"], env={})
        self.assertEqual(code, drop.EXIT_CONFIG)
        self.assertIn("DROP_WEBHOOK_BOB", err)

    def test_bad_webhook_url(self):
        env = {"DROP_WEBHOOK_BOB": "https://evil.example/x"}
        code, out, err, _ = run(["send", "bob", self.file("x"), "--from", "alice"], env=env)
        self.assertEqual(code, drop.EXIT_CONFIG)
        self.assertNotIn("evil.example", err)

    def test_bad_agent_names(self):
        for name in ("Bob", "../x", "", "a" * 33, "chi!"):
            code, _, err, _ = run(["send", name, self.file("x"), "--from", "alice"])
            self.assertEqual(code, drop.EXIT_USAGE, name)

    def test_sender_from_env(self):
        env = {**ENV, "DROP_AGENT": "alice"}
        code, out, err, fake = run(["send", "bob", self.file("x")], env=env)
        self.assertEqual(code, 0, err)
        self.assertIn('"from":"alice"', fake.messages["9001"][0]["content"])

    def test_wrong_bot_token_http_error_is_clean(self):
        env = {**ENV, "DROP_BOT_TOKEN": "nope" * 10}
        code, out, err, _ = run(["read", "bob"], env=env)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertIn("HTTP 401", err)
        self.assertNotIn("nope" * 10, err)

    def test_secrets_never_printed(self):
        env = {**ENV, "DROP_WEBHOOK_LOG": HOOK_LOG}
        fake = FakeDiscord()
        outs = []
        outs += run(["send", "bob", self.file("x"), "--from", "alice"], env=env, fake=fake)[1:3]
        outs += run(["read", "bob"], env=env, fake=fake)[1:3]
        outs += run(["read", "alice"], env=env, fake=fake)[1:3]
        self.assertNoSecrets(*outs)

    def test_redact(self):
        text = f"boom {HOOK_B} and {BOT}"
        self.assertNoSecrets(drop.redact(text))

    def test_network_error_redacted(self):
        def boom(*a):
            raise drop.DropError("network error: " + drop.redact("failed " + HOOK_B), drop.EXIT_HTTP)
        fake = FakeDiscord()
        fake.send = boom
        code, out, err, _ = run(["send", "bob", self.file("x"), "--from", "alice"], fake=fake)
        self.assertEqual(code, drop.EXIT_HTTP)
        self.assertNoSecrets(err)

    def test_body_not_utf8(self):
        path = f"{self.tmp.name}/bin"
        with open(path, "wb") as f:
            f.write(b"\xff\xfe")
        code, _, err, _ = run(["send", "bob", path, "--from", "alice"])
        self.assertEqual(code, drop.EXIT_USAGE)


if __name__ == "__main__":
    unittest.main()
