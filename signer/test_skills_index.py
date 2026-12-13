"""Tests for sign_skills_index.py. No network, no vault, no Cloudflare."""
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import horus_signer as hs
import sign_skills_index as si

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = b'{"kind":"horus-skills-index","signed":true,"skills":[]}\n'


class FakeAPI:
    def __init__(self):
        self.kv, self.ttl, self.calls = {}, {}, []

    def kv_put(self, key, value, ttl=None):
        self.calls.append((key, ttl))
        self.kv[key], self.ttl[key] = value, ttl


class FakeHttp:
    def __init__(self, body, status=200):
        self.body, self.status = body, status

    def get(self, url):
        return self.status, self.body


class SkillsIndexSignature(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pubs = [self.key.public_key(), Ed25519PrivateKey.generate().public_key()]
        self.api = FakeAPI()

    def test_signature_covers_the_exact_served_bytes(self):
        sig = si.sign(INDEX, self.key.sign, self.pubs, self.api)
        self.assertEqual(len(sig), 86)
        self.assertEqual(self.api.kv[si.SKILLS_INDEX_KEY], sig.encode("ascii"))
        self.assertEqual(self.api.calls, [(si.SKILLS_INDEX_KEY, None)])
        self.assertTrue(hs.verify_any(self.pubs, hs.b64u_decode(sig), INDEX))
        self.assertFalse(hs.verify_any(self.pubs, hs.b64u_decode(sig), INDEX + b" "))

    def test_unpinned_key_writes_nothing(self):
        with self.assertRaises(hs.PublishError):
            si.sign(INDEX, Ed25519PrivateKey.generate().sign, self.pubs, self.api)
        self.assertEqual(self.api.kv, {})
        self.assertEqual(self.api.calls, [])

    def test_live_bytes_must_match_the_local_file(self):
        self.assertEqual(si.live_index(FakeHttp(INDEX), INDEX), INDEX)
        with self.assertRaises(hs.PublishError):
            si.live_index(FakeHttp(INDEX + b" "), INDEX)
        with self.assertRaises(hs.PublishError):
            si.live_index(FakeHttp(b"", 503), INDEX)

    def test_index_must_be_a_skills_index(self):
        with self.assertRaises(hs.PublishError):
            si.load_index(os.path.join(HERE, "chart.template.json"))
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "skills.json")
            with open(path, "wb") as fh:
                fh.write(INDEX)
            self.assertEqual(si.load_index(path), INDEX)

    def test_empty_or_oversized_index_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "skills.json")
            with open(path, "wb") as fh:
                fh.write(b"")
            with self.assertRaises(hs.PublishError):
                si.load_index(path)
            with open(path, "wb") as fh:
                fh.write(b"x" * (si.SKILLS_INDEX_MAX + 1))
            with self.assertRaises(hs.PublishError):
                si.load_index(path)


if __name__ == "__main__":
    unittest.main()
