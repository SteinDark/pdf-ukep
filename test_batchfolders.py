from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from batchfolders import plan_batch, ensure_branch
from pdfsign import sign_into_folder
from test_pdfsign import fixture

class Nested(unittest.TestCase):
    def test_duplicates_and_nested_output_excluded(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for rel in ('Север/2026','Юг/2026','Результаты/старые'):
                p=root/rel; p.mkdir(parents=True); (p/'Договор.PDF').write_bytes(fixture())
            (root/'Север.pdf').write_bytes(fixture())
            (root/'Требуют решения.pdf').write_bytes(fixture())
            out=root/'Результаты'
            plan,hold=plan_batch(root,out)
            self.assertEqual(len(plan),4)
            self.assertNotEqual(hold,'Требуют решения')
            produced=[]
            for item in plan:
                branch=ensure_branch(out,item.parents)
                produced.append(sign_into_folder(item.source,branch,'detached',lambda _:b'0\x03\x02\x01\x01',folder_name=item.folder).relative_to(out))
            self.assertEqual(len({str(x).casefold() for x in produced}),4)
            self.assertIn(Path('Север/2026/Договор'),produced)
            self.assertIn(Path('Юг/2026/Договор'),produced)
            self.assertIn(Path('Север (PDF)'),produced)
            self.assertEqual(len(plan_batch(root,out)[0]),4)
            with self.assertRaises(ValueError):
                plan_batch(root,root)

    def test_old_detached_pair_is_preserved_separately(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/'input'; source.mkdir()
            out=root/'out'; out.mkdir()
            pdf=source/'Договор.PDF'; original=fixture(); pdf.write_bytes(original)
            (source/'Договор.PDF.SIG').write_bytes(b'old1')
            (source/'Договор.sig').write_bytes(b'old2')
            (source/'not-associated.sig').write_bytes(b'unrelated')
            plan,_=plan_batch(source,out)
            self.assertEqual(len(plan),1)
            item=plan[0]
            self.assertEqual(len(item.companions),2)
            folder=sign_into_folder(pdf,out,'embedded',lambda _:b'0\x03\x02\x01\x01',companions=item.companions)
            prev=folder
            self.assertEqual((prev/pdf.name).read_bytes(),original)
            self.assertEqual((prev/'Договор.PDF.SIG').read_bytes(),b'old1')
            self.assertEqual((prev/'Договор.sig').read_bytes(),b'old2')
            self.assertFalse((prev/'not-associated.sig').exists())
            self.assertNotEqual((folder/'Договор_signed.pdf').read_bytes(),original)

            detached=root/'detached'; detached.mkdir()
            folder=sign_into_folder(pdf,detached,'detached',lambda _:b'0\x03\x02\x01\x01',companions=item.companions)
            self.assertEqual((folder/pdf.name).read_bytes(),original)
            self.assertEqual((folder/'Договор.PDF.SIG').read_bytes(),b'old1')
            self.assertEqual((folder/'Договор.PDF.new.sig').read_bytes(),b'0\x03\x02\x01\x01')

    def test_signatures_with_other_extensions_and_renames(self):
        from batchfolders import resolve_companions
        with TemporaryDirectory() as tmp:
            root=Path(tmp); source=root/'in'; source.mkdir(); out=root/'out';out.mkdir()
            document=source/'notice.pdf'; raw=fixture(); document.write_bytes(raw)
            named=source/'notice.pdf.p7s'; named.write_bytes(b'named')
            alternate=source/'NOTICE.sgn'; alternate.write_bytes(b'alternate')
            renamed=source/'signature-second.sig'; renamed.write_bytes(b'matches')
            unrelated=source/'elsewhere.p7s'; unrelated.write_bytes(b'other')
            matching=source/'notice.pdf.sig.2'; matching.write_bytes(b'numbered')
            item=plan_batch(source,out)[0][0]
            self.assertEqual(set(item.companions),{named,alternate,matching})
            self.assertEqual(set(resolve_companions(item,lambda pdf,sig: pdf==raw and sig==b'matches')),
                             {named,alternate,renamed,matching})
