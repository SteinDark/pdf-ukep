import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import updates


class UpdatesTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.exe = b"fixture program, not executable"
        self.signed = updates.make_envelope(self.key, "0.8", self.exe)
        self.public = self.key.public_key().public_bytes_raw()

    def test_pins_version_and_payload(self):
        record = updates.verify(self.signed, self.public)
        self.assertEqual(record.version, "0.8")
        self.assertTrue(record.matches(self.exe))
        self.assertFalse(record.matches(self.exe + b"!"))
        wrong = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        with self.assertRaises(ValueError):
            updates.verify(self.signed, wrong)

    def test_offline_keeps_signed_known_update_and_ignores_older(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "cache.json"
            first = updates.check("0.7", file, self.public, lambda url, limit: (
                json.dumps({"tag_name": "v0.8", "draft": False, "prerelease": False}).encode()
                if url == updates.LATEST else self.signed
            ))
            self.assertEqual(first.version, "0.8")
            def offline(url, limit):
                raise OSError("offline")
            self.assertEqual(updates.check("0.7", file, self.public, offline), first)
            self.assertEqual(updates.check("0.7", file, self.public, lambda url, limit:
                b'{"tag_name":"v0.6","draft":false,"prerelease":false}'), first)
            self.assertIsNone(updates.check("0.8", file, self.public, offline))
            file.write_bytes(b'broken')
            self.assertIsNone(updates.check("0.7", file, self.public, offline))

    def test_tag_must_match_signed_version(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(updates.check("0.7", Path(d)/"cache", self.public,
                lambda url, limit: (b'{"tag_name":"v0.9","draft":false,"prerelease":false}'
                                    if url == updates.LATEST else self.signed)))

    def test_install_keeps_previous_and_rejects_conflicts(self):
        record = updates.verify(self.signed, self.public)
        with tempfile.TemporaryDirectory() as d:
            previous = Path(d) / "PDF-UKep.exe"
            previous.write_bytes(b"old")
            with self.assertRaises(ValueError):
                updates.stage(record, previous, lambda url, limit: b"tampered")
            new = updates.stage(record, previous, lambda url, limit: self.exe)
            self.assertEqual(new.name, "PDF-UKep-0.8.exe")
            self.assertEqual(new.read_bytes(), self.exe)
            self.assertEqual(previous.read_bytes(), b"old")
            new.write_bytes(b"unexpected")
            with self.assertRaises(FileExistsError):
                updates.stage(record, previous, lambda url, limit: self.exe)
            self.assertEqual(new.read_bytes(), b"unexpected")
