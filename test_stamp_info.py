import unittest
from stamp_info import collect_previous, clean_name
from test_pdfsign import fixture
from pdfsign import prepare
CMS=b'0\x03\x02\x01\x01'
class StampInfoTests(unittest.TestCase):
    def test_only_verified_names_and_independent_signature_types(self):
        base=fixture()
        signed=prepare(base).finish(CMS)
        def check(payload,cms):
            if cms==b'bad': raise ValueError()
            return [{'name':'Иванов Иван Иванович','thumb':'1'},
                    {'name':'Петрова Анна Петровна','thumb':'2'}]
        rows,failed=collect_previous(signed,[CMS,b'bad'],check)
        self.assertEqual([(x.name,x.kind) for x in rows],[
          ('Иванов Иван Иванович','embedded'),('Петрова Анна Петровна','embedded'),
          ('Иванов Иван Иванович','detached'),('Петрова Анна Петровна','detached')])
        self.assertEqual(failed,1)
    def test_strip_controls_and_compact_display(self):
        self.assertEqual(clean_name('  Иванов\t Иван\n\u202e  '),'Иванов Иван')
