import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import updates


class CleanupTest(unittest.TestCase):
    def setUp(self):
        key=Ed25519PrivateKey.generate()
        self.public=key.public_key().public_bytes_raw()
        self.payload=b"known previous PDF-UKep build"
        self.blob=updates.make_envelope(key,"0.12",self.payload)

    def test_authenticated_predecessor_only(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            old=folder/"PDF-UKep.exe"
            old.write_bytes(self.payload)
            sibling=folder/"PDF-UKep-0.12.exe"
            sibling.write_bytes(self.payload)
            doc=folder/"contract.pdf"
            doc.write_bytes(b"document")
            nxt=folder/"PDF-UKep-0.13.exe"
            nxt.write_bytes(b"replacement")
            with patch.object(updates,"VERSION","0.12"):
                args=updates.cleanup_arguments(old,self.public,lambda url,limit:self.blob)
            self.assertEqual(args[:2],["--finish-update","PDF-UKep.exe"])
            self.assertTrue(updates.remove_predecessor(nxt,"0.13",args[1],args[2],self.public))
            self.assertFalse(old.exists())
            self.assertTrue(sibling.exists() and nxt.exists() and doc.exists())

    def test_never_remove_on_mismatch_untrusted_path_or_same_version(self):
        import base64
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            old=folder/"PDF-UKep-0.12.exe"
            old.write_bytes(b"changed")
            nxt=folder/"PDF-UKep-0.13.exe"
            nxt.write_bytes(b"keep")
            blob=base64.urlsafe_b64encode(self.blob).decode("ascii")
            for path in [str(old), "../PDF-UKep-0.12.exe", old.name,nxt.name,"document.pdf"]:
                self.assertFalse(updates.remove_predecessor(nxt,"0.13",path,blob,self.public))
            self.assertFalse(updates.remove_predecessor(nxt,"0.12",old.name,blob,self.public))
            self.assertTrue(old.exists())
            self.assertEqual(nxt.read_bytes(),b"keep")

    def test_consumers_without_matching_binary_manifest_do_not_send_cleanup(self):
        with tempfile.TemporaryDirectory() as d, patch.object(updates,"VERSION","0.12"):
            previous=Path(d)/"PDF-UKep.exe"
            previous.write_bytes(b"not release")
            self.assertEqual(updates.cleanup_arguments(previous,self.public,lambda url,limit:self.blob),[])
