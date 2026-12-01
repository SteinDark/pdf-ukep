import unittest
from test_pdfsign import fixture
from pdfsign import prepare, inspection, normalize_sig
from base64 import b64encode
CMS=b'\x30\x03\x02\x01\x01'
class Verification(unittest.TestCase):
    def test_document_and_signature(self):
        original=fixture()
        self.assertEqual(inspection(original),[])
        d=prepare(original)
        final=d.finish(CMS)
        fields=inspection(final)
        self.assertEqual([(x.name,x.whole,x.payload,x.cms) for x in fields],[(d.name,True,d.payload(),CMS)])
        with self.assertRaises(ValueError): normalize_sig(CMS+b'any other data')
        self.assertEqual(normalize_sig(b64encode(CMS)),CMS)

        ber=b'\x30\x80\x02\x01\x01\x00\x00'
        self.assertEqual(normalize_sig(b64encode(ber)),ber)
        for invalid in (ber[:-1],ber+b'x',b'\x30\x80\x04\x80\x00\x00\x00\x00'):
            with self.assertRaises(ValueError): normalize_sig(invalid)
