import datetime as dt
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from PIL import Image
from reportlab.pdfgen.canvas import Canvas

from merge_pdf import assemble
from pdfsign import extract, inspection, reader, sign_one


class MergeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'PDF-UKep merge test')])
        now = dt.datetime.now(dt.timezone.utc)
        cls.certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                           .public_key(cls.key.public_key()).serial_number(1)
                           .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
                           .sign(cls.key, hashes.SHA256()))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.output = self.folder / 'Собранный документ.pdf'
        self.original = self.folder / 'Первый PDF.pdf'
        document = Canvas(str(self.original), pagesize=(430, 550))
        document.drawString(25, 500, 'Source PDF')
        document.save()

    def cms(self, payload):
        return (pkcs7.PKCS7SignatureBuilder().set_data(payload)
                .add_signer(self.certificate, self.key, hashes.SHA256())
                .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary]))

    def test_mixed_pages_in_order_and_signature_cover_the_result(self):
        notes = self.folder / 'Заметки.txt'
        notes.write_bytes('Первая страница'.encode('cp1251'))
        image = self.folder / 'Фото.jpeg'
        with Image.new('RGB', (120, 60), 'blue') as picture:
            picture.save(image)
        signed_payloads = []

        def signer(payload):
            signed_payloads.append(payload)
            return self.cms(payload)

        self.assertEqual(3, assemble([notes, image, self.original], self.output, signer=signer))
        data = self.output.read_bytes()
        pages = reader(data).pages
        self.assertIn('Первая страница', pages[0].extract_text())
        self.assertEqual(1, len(pages[1].images))
        self.assertEqual(430, pages[2].mediabox.width)
        self.assertIn('Source PDF', pages[2].extract_text())
        records = inspection(data)
        self.assertEqual(1, len(records))
        self.assertFalse(records[0].error)
        payload, cms = extract(data, records[0].name)
        self.assertEqual([payload], signed_payloads)
        self.assertEqual([self.certificate], pkcs7.load_der_pkcs7_certificates(cms))

    def test_unsigned_merge_can_be_saved_without_certificate(self):
        self.assertEqual(2, assemble([self.original, self.original], self.output))
        data = self.output.read_bytes()
        self.assertEqual(2, len(reader(data).pages))
        self.assertFalse(inspection(data))

    def test_source_signatures_stay_with_source_and_final_has_its_own(self):
        signed = sign_one(self.original, self.folder, 'embedded', self.cms)
        original = signed.read_bytes()
        self.assertEqual(1, assemble([signed], self.output, signer=self.cms))
        records = inspection(self.output.read_bytes())
        self.assertEqual(1, len(records))
        self.assertNotEqual(inspection(original)[0].name, records[0].name)
        self.assertEqual(original, signed.read_bytes())

    def test_signing_failure_does_not_publish_unsigned_output(self):
        def reject(payload):
            raise RuntimeError('КриптоПро отклонил подпись')

        with self.assertRaisesRegex(RuntimeError, 'отклонил подпись'):
            assemble([self.original], self.output, signer=reject)
        self.assertFalse(self.output.exists())

    def test_invalid_input_is_named_and_no_partial_pdf_is_written(self):
        bad = self.folder / 'Повреждённый.png'
        bad.write_bytes(b'not a PNG')
        with self.assertRaisesRegex(ValueError, 'Повреждённый.png'):
            assemble([self.original, bad], self.output)
        self.assertFalse(self.output.exists())

    def test_target_created_during_signing_is_never_replaced(self):
        def create_then_sign(payload):
            self.output.write_bytes(b'Existing file')
            return self.cms(payload)

        with self.assertRaises(FileExistsError):
            assemble([self.original], self.output, signer=create_then_sign)
        self.assertEqual(b'Existing file', self.output.read_bytes())
