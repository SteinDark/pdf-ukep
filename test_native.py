import unittest
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,pkcs7
from app import provider,b64,provider_batch
from test_pdfsign import fixture
from pdfsign import prepare,inspection

class NativeVerification(unittest.TestCase):
    def test_verify_real_cms_and_detect_tampering(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'Synthetic PDF test')])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
              .not_valid_after(now+timedelta(days=1)).sign(key,hashes.SHA256()))
        def cms(payload):
            return (pkcs7.PKCS7SignatureBuilder().set_data(payload).add_signer(cert,key,hashes.SHA256())
                .sign(Encoding.DER,[pkcs7.PKCS7Options.DetachedSignature,pkcs7.PKCS7Options.Binary]))
        def check(payload,signature):
            result=provider('verify',data=b64(payload),cms=b64(signature))
            self.assertTrue(result['ok'])
            self.assertFalse(result['trusted'])
            self.assertEqual(result['trust_route'],'local_then_windows')
            self.assertGreaterEqual(result['signature_ms'],0)
            self.assertGreaterEqual(result['trust_ms'],0)
        original=fixture()
        companion=cms(original)
        from unittest.mock import patch
        import subprocess
        with patch("app.subprocess.Popen", wraps=subprocess.Popen) as child:
            with provider_batch():
                check(original,companion)
                with self.assertRaises(RuntimeError):check(original+b'tamper',companion)
                check(original,companion)
            self.assertEqual(child.call_count,1)
        record=provider('describe',data=b64(original),cms=b64(companion))
        self.assertTrue(record['matched'])
        self.assertEqual([x['name'] for x in record['items']],['Synthetic PDF test'])
        self.assertTrue(provider('match',data=b64(original),cms=b64(companion))['matched'])
        self.assertFalse(provider('match',data=b64(original+b'tamper'),cms=b64(companion))['matched'])
        with self.assertRaises(RuntimeError):check(original+b'tamper',companion)
        first=prepare(original);signed=first.finish(cms(first.payload()))
        second=prepare(signed);both=second.finish(cms(second.payload()))
        findings=inspection(both)
        self.assertEqual([f.whole for f in findings],[False, True])
        for f in findings:check(f.payload,f.cms)
