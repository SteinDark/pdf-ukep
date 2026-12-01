import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pdfsign import inspection, prepare, reader, sign_into_folder
from stamp_info import SignerLabel
from stamp_pdf import stamp_pages, visible_copy
from test_pdfsign import fixture


CMS = b'0\x03\x02\x01\x01'
ROWS = [SignerLabel('Test Typed Signer', 'current')]


class DetachedStamp(unittest.TestCase):
    def test_appends_before_signing_and_publishes_only_the_exact_signed_pdf(self):
        original = fixture()
        pages = stamp_pages(ROWS, 0, preview=False)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'document.pdf'
            source.write_bytes(original)
            out = root / 'out'
            out.mkdir()
            signed = []

            def sign(payload):
                signed.append(payload)
                return hashlib.sha256(payload).digest()

            folder = sign_into_folder(
                source, out, 'detached', sign, stamp=lambda raw, old: (pages, None),
            )
            self.assertEqual({p.name for p in folder.iterdir()}, {'document.pdf', 'document.pdf.sig'})
            result = (folder / 'document.pdf').read_bytes()
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(signed, [result])
            self.assertEqual((folder / 'document.pdf.sig').read_bytes(), hashlib.sha256(result).digest())
            self.assertEqual(len(reader(result).pages), len(reader(original).pages) + 1)
            self.assertIn(ROWS[0].name, reader(result).pages[-1].extract_text())
            self.assertEqual(inspection(result), [])

    def test_existing_signatures_keep_exact_pdf_and_preview_only(self):
        original = fixture()
        for has_embedded in (True, False):
            with self.subTest(embedded=has_embedded), TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / 'document.pdf'
                before = prepare(original).finish(CMS) if has_embedded else original
                source.write_bytes(before)
                out = root / 'out'
                out.mkdir()
                previous = root / 'document.pdf.sig'
                if not has_embedded:
                    previous.write_bytes(CMS)
                view = visible_copy(before, stamp_pages(ROWS, 0, preview=True))

                def sign(payload):
                    self.assertEqual(payload, before)
                    return CMS

                folder = sign_into_folder(
                    source, out, 'detached', sign, stamp=lambda raw, old: (None, view),
                    companions=() if has_embedded else (previous,),
                )
                self.assertEqual((folder / source.name).read_bytes(), before)
                self.assertIn(view, [p.read_bytes() for p in folder.iterdir() if p.suffix == '.pdf'])
                if not has_embedded:
                    self.assertEqual((folder / previous.name).read_bytes(), CMS)
                    self.assertEqual((folder / 'document.pdf.new.sig').read_bytes(), CMS)

    def test_existing_detached_or_embedded_signatures_prevent_wrong_callback(self):
        original = fixture()
        pages = stamp_pages(ROWS, 0, preview=False)
        for has_embedded in (True, False):
            with self.subTest(embedded=has_embedded), TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / 'document.pdf'
                source.write_bytes(prepare(original).finish(CMS) if has_embedded else original)
                out = root / 'out'
                out.mkdir()
                previous = root / 'document.pdf.sig'
                if not has_embedded:
                    previous.write_bytes(CMS)
                with self.assertRaises(ValueError):
                    sign_into_folder(
                        source, out, 'detached', lambda _: self.fail('signer must not be called'),
                        stamp=lambda raw, old: (pages, None),
                        companions=() if has_embedded else (previous,),
                    )
                self.assertEqual(list(out.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
