import io, tempfile, unittest
from pathlib import Path
from test_pdfsign import fixture
from pdfsign import prepare, inspection, unsigned_copy, SigningRestricted, hold_copy
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DictionaryObject, NameObject
CMS=b'\x30\x03\x02\x01\x01'
class Derivative(unittest.TestCase):
    def test_preserve_original_and_regenerate(self):
        original=prepare(fixture()).finish(CMS)
        r=PdfReader(io.BytesIO(original));w=PdfWriter(r,incremental=True)
        w._objects.extend([None]*max(0,int(r.trailer['/Size'])-1-len(w._objects)))
        w.root_object[NameObject('/Perms')]=DictionaryObject()
        buf=io.BytesIO();w.write(buf);restricted=buf.getvalue()
        with self.assertRaises(SigningRestricted): prepare(restricted)
        replacement=unsigned_copy(restricted)
        self.assertEqual(inspection(replacement),[])
        self.assertEqual(len(PdfReader(io.BytesIO(replacement)).pages),1)
        self.assertNotIn('/Perms',PdfReader(io.BytesIO(replacement)).root_object)
        self.assertEqual(len(inspection(prepare(replacement).finish(CMS))),1)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); original_path=p/'a.pdf';original_path.write_bytes(restricted)
            folder=p/'out';folder.mkdir(); sidecar=p/'a.pdf.sgn';sidecar.write_bytes(b'previous'); copy=hold_copy(original_path,folder,companions=(sidecar,))
            self.assertEqual((copy.parent/sidecar.name).read_bytes(),b'previous')
            self.assertEqual(copy.parent.name,'Требуют решения')
            self.assertEqual(copy.read_bytes(),restricted)
            self.assertEqual(original_path.read_bytes(),restricted)
