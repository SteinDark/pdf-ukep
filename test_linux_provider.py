import unittest
from datetime import datetime, timezone
from unittest.mock import patch
import linux_provider as provider

CERTS = """
1-------
Issuer : CN=Test CA
Subject : CN=Тестовый Подписант, O=Example
Serial : 0x0102
SHA1 Thumbprint : 00112233445566778899AABBCCDDEEFF00112233
PublicKey Algorithm : GOST R 34.10-2012 (256 bits)
Not valid before : 10/06/2024 07:34:56 UTC
Not valid after : 10/06/2030 07:34:56 UTC
PrivateKey Link : Yes
2-------
Issuer : CN=Test CA
Subject : CN=Without key
SHA1 Thumbprint : 22112233445566778899AABBCCDDEEFF00112233
PublicKey Algorithm : GOST R 34.10-2012 (256 bits)
Not valid before : 10/06/2024 07:34:56 UTC
Not valid after : 10/06/2030 07:34:56 UTC
PrivateKey Link : No
[ErrorCode: 0x00000000]
"""


class ProviderTests(unittest.TestCase):
    def test_lists_only_current_gost_certificate_with_key(self):
        result = provider.parse_personal(CERTS, datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual([x["subject"] for x in result], ["Тестовый Подписант"])
        self.assertEqual(result[0]["serial"], "0102")
        self.assertEqual(result[0]["until"], "10.06.2030")

    def test_match_does_not_claim_trust_and_verify_checks_chain(self):
        signer = {"thumb": "00112233445566778899AABBCCDDEEFF00112233", "subject": "Test"}
        invocations = []
        def fake_run(name, args):
            invocations.append((name, tuple(args)))
            return (not "-errchain" in args, "0x800B0109", "")
        with patch.object(provider, "cms_signers", return_value=[signer]), patch.object(provider, "run_tool", fake_run):
            result = provider.inspect("verify", b"pdf", b"cms")
        self.assertFalse(result["trusted"])
        self.assertIn("-nochain", invocations[0][1])
        self.assertIn("-errchain", invocations[1][1])



class LinuxReleaseTests(unittest.TestCase):
    def test_keeps_windows_and_linux_release_channels_separate(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import updates
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        blob = updates.make_envelope(key, "0.17", b"deb", linux=True)
        with self.assertRaises(ValueError):
            updates.verify(blob, public)
        with TemporaryDirectory() as root:
            def fetch(url, limit):
                if url == updates.LINUX_INDEX:
                    return json.dumps([
                        {"tag_name": "v0.70", "draft": False},
                        {"tag_name": "linux-v0.17", "draft": False}
                    ]).encode()
                self.assertTrue(url.endswith("/linux-v0.17/linux-v1.json"))
                return blob
            self.assertEqual(updates.check_linux("0.16", Path(root) / "cache", public, fetch).version, "0.17")
