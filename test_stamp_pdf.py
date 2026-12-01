from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from pdfsign import inspection, prepare, reader, sign_into_folder
from stamp_info import SignerLabel
from stamp_pdf import stamp_pages, visible_copy
from test_pdfsign import fixture
CMS=b'0\x03\x02\x01\x01'
ROWS=[SignerLabel('Иванов Иван Иванович','current')]
class StampPdf(unittest.TestCase):
    def test_signed_stamp_vs_separate_copy(self):
        raw=fixture()
        page=stamp_pages(ROWS,0,preview=False)
        self.assertIn('Иванов Иван Иванович',reader(page).pages[0].extract_text())
        first=prepare(raw,stamp_pages=page).finish(CMS)
        self.assertTrue(first.startswith(raw))
        self.assertTrue(inspection(first)[0].whole)
        self.assertEqual(len(reader(first).pages),2)
        previous=prepare(raw).finish(CMS)
        preview=visible_copy(previous,stamp_pages(ROWS,0,preview=True))
        self.assertEqual(inspection(preview),[])
        self.assertIn('Копия для просмотра',reader(preview).pages[-1].extract_text())
        with TemporaryDirectory() as d:
            p=Path(d);source=p/'a.pdf';source.write_bytes(previous)
            out=p/'out';out.mkdir()
            folder=sign_into_folder(source,out,'embedded',lambda _:CMS,
                                    stamp=lambda original,old:(None,preview))
            self.assertEqual((folder/'a_сведения_о_подписях.pdf').read_bytes(),preview)
            result=(folder/'a_signed.pdf').read_bytes()
            self.assertTrue(result.startswith(previous))
            self.assertEqual(len(reader(result).pages),1)
            self.assertEqual(len(inspection(result)),2)
