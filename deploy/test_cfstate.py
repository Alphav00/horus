"""Offline tests for cfstate.py. No network, no token, no Cloudflare: the API is faked.

Run:  python3 -m unittest -v deploy/test_cfstate.py    (from the repo root)
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cfstate", os.path.join(HERE, "cfstate.py"))
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)
META_PATH = os.path.join(HERE, "meta.json")
META = json.load(open(META_PATH))
SECRET_LOOKING = "VALUE-MUST-NOT-PRINT"


def live_settings(**extra):
    s = {f: copy.deepcopy(META[f]) for f in cf.FIELDS}
    s["bindings"] = s["bindings"] + [{"type": "secret_text", "name": "PREFIX_SALT"},
                                     {"type": "secret_text", "name": "CONVERGE_KEY"}]
    s.update(extra)
    return s


def fake_api(settings, horus_version="v1", games_version="gh1", routes=None, workers_dev=False):
    def dep(v):
        return {"deployments": [
            {"id": "old", "created_on": "2026-11-01T00:00:00Z", "versions": [{"version_id": "v0", "percentage": 100}]},
            {"id": "cur", "created_on": "2026-11-28T00:00:00Z", "versions": v}]}

    def get(auth, path, what):
        assert auth == "Bearer tok"
        if "zones?name" in path:
            return [{"id": "z1"}]
        if path.endswith("/horus/settings"):
            return settings
        if "/horus/deployments" in path:
            return dep(horus_version if isinstance(horus_version, list) else [{"version_id": horus_version, "percentage": 100}])
        if "/games-hub/deployments" in path:
            return dep([{"version_id": games_version, "percentage": 100}])
        if path.endswith("/subdomain"):
            return {"enabled": workers_dev, "previews_enabled": False}
        if "domains?service=horus" in path:
            return [{"hostname": "horus.pathofphi.com", "service": "horus", "environment": "production", "zone_name": "pathofphi.com"}]
        if "/workers/routes" in path:
            return routes if routes is not None else [{"pattern": "games.pathofphi.com/*", "script": "games-hub"}]
        raise AssertionError("unexpected GET " + path)
    return get


class CfStateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.auth = os.path.join(self.dir.name, "auth")
        open(self.auth, "w").write("Authorization: Bearer tok\n")

    def tearDown(self):
        self.dir.cleanup()

    def snap(self, name, **kw):
        out = os.path.join(self.dir.name, name)
        cf.get = fake_api(**kw)
        with contextlib.redirect_stdout(io.StringIO()):
            cf.snapshot(self.auth, out)
        return out

    def run_rc(self, fn, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                fn(*args)
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def test_settings_match(self):
        rc, out = self.run_rc(cf.settings_check, META_PATH, self.snap("s.json", settings=live_settings()))
        self.assertEqual(rc, 0)
        self.assertIn("CONVERGE_KEY", out)

    def test_settings_mismatch_redacted(self):
        s = live_settings(compatibility_date="2026-11-20")
        s["bindings"][2]["namespace_id"] = SECRET_LOOKING
        s["bindings"].append({"type": "plain_text", "name": "EXTRA", "text": SECRET_LOOKING})
        rc, out = self.run_rc(cf.settings_check, META_PATH, self.snap("s.json", settings=s))
        self.assertEqual(rc, 6)
        self.assertIn("HORUS (kv_namespace) differs in ['namespace_id']", out)
        self.assertIn("EXTRA (plain_text) is live but would be DROPPED", out)
        self.assertIn("compatibility_date", out)
        self.assertNotIn(SECRET_LOOKING, out)

    def test_extra_live_limits_key_aborts(self):
        rc, out = self.run_rc(cf.settings_check, META_PATH,
                              self.snap("s.json", settings=live_settings(limits={"cpu_ms": SECRET_LOOKING})))
        self.assertEqual(rc, 6)
        self.assertIn("limits: set live but not sent", out)
        self.assertNotIn(SECRET_LOOKING, out)

    def test_empty_extra_keys_pass(self):
        rc, _ = self.run_rc(cf.settings_check, META_PATH,
                            self.snap("s.json", settings=live_settings(limits={}, tags=[], migration_tag=None)))
        self.assertEqual(rc, 0)

    def test_annotations_only_difference_passes(self):
        # Live annotations are per-version metadata (docs: not inherited); they must not block the deploy.
        s = live_settings(annotations={"workers/triggered_by": "upload", "workers/message": SECRET_LOOKING})
        rc, out = self.run_rc(cf.settings_check, META_PATH, self.snap("s.json", settings=s))
        self.assertEqual(rc, 0, out)
        self.assertIn("serve /contracts/silas-vance-answers.schema.json", out)
        self.assertNotIn(SECRET_LOOKING, out)

    def test_annotations_with_other_unknown_key_still_fails(self):
        s = live_settings(annotations={"workers/triggered_by": "upload"}, logpush_extra={"x": SECRET_LOOKING})
        rc, out = self.run_rc(cf.settings_check, META_PATH, self.snap("s.json", settings=s))
        self.assertEqual(rc, 6)
        self.assertIn("logpush_extra: set live but not sent", out)
        self.assertNotIn("annotations:", out)
        self.assertNotIn(SECRET_LOOKING, out)

    def test_meta_annotations_validated(self):
        snap = self.snap("s.json", settings=live_settings())
        for bad in ({}, {"workers/triggered_by": "upload"}, {"workers/message": 1}, None):
            m = copy.deepcopy(META)
            if bad is None:
                m.pop("annotations")
            else:
                m["annotations"] = bad
            p = os.path.join(self.dir.name, "meta.json")
            json.dump(m, open(p, "w"))
            with self.assertRaises(SystemExit) as e:
                with contextlib.redirect_stdout(io.StringIO()):
                    cf.settings_check(p, snap)
            self.assertIn("annotations", str(e.exception.code), bad)

    def test_compare_ignores_annotation_change(self):
        a = self.snap("a.json", settings=live_settings(annotations={"workers/triggered_by": "upload"}))
        b = self.snap("b.json", horus_version="v2", settings=live_settings(
            annotations={"workers/triggered_by": "upload", "workers/message": META["annotations"]["workers/message"]}))
        self.assertEqual(self.run_rc(cf.compare, a, b)[0], 0)

    def test_compare_only_horus_version_changed(self):
        a = self.snap("a.json", settings=live_settings())
        b = self.snap("b.json", settings=live_settings(), horus_version="v2")
        self.assertEqual(self.run_rc(cf.compare, a, b)[0], 0)

    def test_compare_flags_isolation_changes(self):
        a = self.snap("a.json", settings=live_settings(limits={"cpu_ms": 50}))
        cases = {"games-hub": dict(games_version="gh2"),
                 "route": dict(routes=[{"pattern": "horus.pathofphi.com/*", "script": "horus"}]),
                 "workers.dev": dict(workers_dev=True),
                 "limits": dict(settings=live_settings(limits={"cpu_ms": SECRET_LOOKING}))}
        for name, kw in cases.items():
            kw.setdefault("settings", live_settings(limits={"cpu_ms": 50}))
            rc, out = self.run_rc(cf.compare, a, self.snap(name + ".json", **kw))
            self.assertEqual(rc, 7, name)
            self.assertNotIn(SECRET_LOOKING, out, name)

    def test_split_deployment_recorded(self):
        p = self.snap("s.json", settings=live_settings(),
                      horus_version=[{"version_id": "v1", "percentage": 90}, {"version_id": "v2", "percentage": 10}])
        self.assertEqual(len(json.load(open(p))["horus_active"]["versions"]), 2)


if __name__ == "__main__":
    unittest.main()
