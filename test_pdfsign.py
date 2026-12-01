import io, tempfile, unittest
from pathlib import Path
from pypdf import PdfReader, PdfWriter
from pdfsign import prepare, extract, publish, sign_one

def fixture():
    b=io.BytesIO()
    w=PdfWriter(); w.add_blank_page(width=200,height=100); w.write(b)
    return b.getvalue()

class Tests(unittest.TestCase):
    def test_incremental_ranges(self):
        original=fixture(); pending=prepare(original)
        sample=b"\x30\x03\x02\x01\x01"
        result=pending.finish(sample)
        self.assertTrue(result.startswith(original))
        self.assertEqual(extract(result,pending.name),(pending.payload(),sample))
        self.assertEqual(len(PdfReader(io.BytesIO(result)).pages),1)
        second=prepare(result)
        again=second.finish(sample)
        from pdfsign import inspection
        before=inspection(result)[0]; first,last=inspection(again)
        self.assertEqual((first.name,first.payload,first.cms),(before.name,before.payload,before.cms))
        self.assertFalse(first.whole)
        self.assertTrue(last.whole)
        self.assertTrue(again.startswith(result))
        with self.assertRaises(ValueError): pending.finish(b'x'*65537)

    def test_no_overwrite_and_batch_components(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); origin=root/'Юникод.pdf'; origin.write_bytes(fixture())
            blocked=root/'Юникод_signed.pdf'; blocked.write_bytes(b'untouched')
            with self.assertRaises(FileExistsError): publish(blocked,b'bad')
            self.assertEqual(blocked.read_bytes(),b'untouched')
            before=origin.read_bytes()
            a=sign_one(origin,root,'detached',lambda data:b"\x30\x03\x02\x01\x01")
            self.assertEqual(a.name,'Юникод.pdf.sig')
            self.assertEqual(a.read_bytes(),b"\x30\x03\x02\x01\x01")
            self.assertEqual(origin.read_bytes(),before)
            with self.assertRaises(FileExistsError): sign_one(origin,root,'embedded',lambda data:self.fail('signer was called on collision'))

if __name__=='__main__': unittest.main()
