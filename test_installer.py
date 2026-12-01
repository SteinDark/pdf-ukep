import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import updates


class SetupUpdateTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw()

    def test_setup_signature_cannot_validate_as_portable_or_vice_versa(self):
        portable = updates.make_envelope(self.key, "0.15", b"portable")
        setup = updates.make_envelope(self.key, "0.15", b"installer", setup=True)
        self.assertTrue(updates.verify(setup, self.public, setup=True).matches(b"installer"))
        with self.assertRaises(ValueError):
            updates.verify(setup, self.public)
        with self.assertRaises(ValueError):
            updates.verify(portable, self.public, setup=True)

    def test_installed_executable_uses_one_known_per_user_path(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            standard = base / "Programs" / "PDF-UKep" / "PDF-UKep.exe"
            self.assertTrue(updates.is_installed(standard, base))
            self.assertFalse(updates.is_installed(base / "PDF-UKep.exe", base))
            self.assertFalse(updates.is_installed(standard.with_name("PDF-UKep-0.14.exe"), base))

    def test_custom_registered_path_is_installed_but_other_copies_are_portable(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            folder = base / "Custom install"
            shared = base / "Shared install"
            with patch.object(updates, "registered_installs",
                              return_value=((folder, "/CURRENTUSER"), (shared, "/ALLUSERS"))):
                self.assertEqual(updates.install_mode(folder / "PDF-UKep.exe", base), "/CURRENTUSER")
                self.assertEqual(updates.install_mode(shared / "PDF-UKep.exe", base), "/ALLUSERS")
                self.assertFalse(updates.is_installed(base / "Portable" / "PDF-UKep.exe", base))

    def test_only_request_installer_with_matching_signed_version_and_bytes(self):
        blob = updates.make_envelope(self.key, "0.15", b"installer", setup=True)
        requested = []
        def download(url, limit):
            requested.append(url.rsplit("/", 1)[-1])
            return blob if url.endswith(".json") else b"installer"
        with tempfile.TemporaryDirectory() as root:
            dest = updates.stage_installer("0.15", Path(root), self.public, download)
            self.assertEqual(dest.read_bytes(), b"installer")
            self.assertEqual(requested, ["setup-v1.json", "PDF-UKep-Setup-0.15.exe"])
            with self.assertRaises(ValueError):
                updates.stage_installer("0.16", Path(root), self.public, download)

