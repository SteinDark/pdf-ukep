from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import updates


class ManagedUpdateTests(unittest.TestCase):
    def setUp(self):
        key=Ed25519PrivateKey.generate()
        self.public=key.public_key().public_bytes_raw()
        self.data=b"new binary"
        self.manifest=updates.make_envelope(key,"0.18",self.data)

    def test_relaunch_falls_back_if_bytes_are_modified_or_version_is_old(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            path=root/"PDF-UKep-0.18.exe"
            path.write_bytes(self.data)
            (root/"active.json").write_bytes(self.manifest)
            self.assertEqual(updates.active_managed(root,"0.17",self.public)[1],path)
            self.assertIsNone(updates.active_managed(root,"0.18",self.public))
            path.write_bytes(b"changed")
            self.assertIsNone(updates.active_managed(root,"0.17",self.public))

    def test_failed_preflight_does_not_activate_download(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            record=updates.verify(self.manifest,self.public)
            with patch.object(updates,"VERSION","0.17"), \
                 patch.object(updates,"stage",return_value=root/"PDF-UKep-0.18.exe"), \
                 patch.object(updates,"preflight",side_effect=RuntimeError("failure")):
                with self.assertRaises(RuntimeError):
                    updates.start_managed(record,self.manifest,root,self.public)
            self.assertFalse((root/"active.json").exists())

