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




    def test_cache_only_verify_succeeds_without_online_fallback(self):
        from unittest.mock import call
        signer = {"thumb": "00112233445566778899AABBCCDDEEFF00112233", "subject": "Test"}
        with patch.object(provider, "cms_signers", return_value=[signer]), patch.object(provider, "run_tool", return_value=(True, "0", "")) as run:
            self.assertTrue(provider.inspect("verify", b"pdf", b"cms")["trusted"])
        self.assertEqual(len(run.call_args_list), 2)
        self.assertEqual(run.call_args_list[1].args[1][4:6], ["-errchain", "-nonet"])

    def test_verify_falls_back_only_for_missing_cache_data(self):
        signer = {"thumb": "00112233445566778899AABBCCDDEEFF00112233", "subject": "Test"}
        scenarios = [
            ("0x80092013", "", True),
            ("0x00000002", "chain status 0x1010040", True),
            ("0x00000002", "chain status 0x1010044", False),
            ("0x800B010C", "", False),
            ("0x800B0101", "", False),
            ("2", "unrecognized option: -nonet", True),
            ("2", "other failure", False),
        ]
        for code, output, fallback in scenarios:
            with self.subTest(code=code, output=output), patch.object(provider, "cms_signers", return_value=[signer]), patch.object(provider, "run_tool", side_effect=[(True,"0",""), (False,code,output), (True,"0","")]) as run:
                result = provider.inspect("verify", b"pdf", b"cms")
                self.assertEqual(result["trusted"], fallback)
                self.assertEqual(len(run.call_args_list), 3 if fallback else 2)
                if fallback:
                    self.assertNotIn("-nonet", run.call_args.args[1])
                    self.assertIn("-errchain", run.call_args.args[1])

    def test_sign_removes_failed_local_artifact_before_online_fallback(self):
        from pathlib import Path
        signature = b"\x30\x03\x02\x01\x01"
        def fake_run(name, args):
            self.assertIn("-errchain", args)
            self.assertNotIn("-norev", args)
            path = Path(args[-1])
            if "-nonet" in args:
                path.write_bytes(b"failed")
                return False, "0x80092013", ""
            self.assertFalse(path.exists())
            path.write_bytes(signature)
            return True, "0", ""
        with patch.object(provider, "run_tool", side_effect=fake_run) as run:
            self.assertEqual(provider.sign("1"*40,b"pdf"),signature)
        self.assertEqual(run.call_count,2)



    def test_new_signature_has_one_full_integrity_and_trust_command_on_cache_hit(self):
        signer = {"thumb": "1"*40, "subject": "Test"}
        with patch.object(provider, "cms_signers", return_value=[signer]), patch.object(
            provider, "run_tool", return_value=(True, "0", "")
        ) as run:
            result = provider.inspect("verify_new", b"pdf", b"cms", expected_thumb="1"*40)
        self.assertTrue(result["trusted"])
        self.assertEqual(result["trust_route"], "local")
        run.assert_called_once()
        args = run.call_args.args[1]
        self.assertIn("-errchain", args)
        self.assertIn("-nonet", args)
        self.assertNotIn("-nochain", args)

    def test_unexpected_signer_after_creation_is_rejected_before_any_check(self):
        with patch.object(provider, "cms_signers", return_value=[{"thumb": "2"*40, "subject": "Test"}]), patch.object(
            provider, "run_tool"
        ) as run:
            with self.assertRaises(RuntimeError):
                provider.inspect("verify_new", b"pdf", b"cms", expected_thumb="1"*40)
        run.assert_not_called()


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


class CmsIdentityTest(unittest.TestCase):
    def test_read_identity_from_detached_der(self):
        from importlib.util import find_spec
        if not find_spec("asn1crypto"):
            self.skipTest("Linux-only CMS dependency")
        from datetime import timedelta
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Тестовый Подписант")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(123).not_valid_before(now-timedelta(days=1))
                .not_valid_after(now+timedelta(days=1)).sign(key, hashes.SHA256()))
        builder = pkcs7.PKCS7SignatureBuilder().set_data(b"test").add_signer(cert, key, hashes.SHA256())
        data = builder.sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
        signer, = provider.cms_signers(data)
        self.assertEqual(signer["name"], "Тестовый Подписант")
        self.assertEqual(signer["thumb"], cert.fingerprint(hashes.SHA1()).hex().upper())
        with self.assertRaises(RuntimeError):
            provider.cms_signers(builder.sign(Encoding.DER, [pkcs7.PKCS7Options.Binary]))
