from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from batchfolders import plan_batch,ensure_branch
from pdfsign import reader,sign_into_folder
from stamp_info import SignerLabel
from stamp_pdf import stamp_pages
from test_pdfsign import fixture
CMS=b'0\x03\x02\x01\x01'
class Release05(unittest.TestCase):
    def test_gost_mark_certificate_data(self):
        row=SignerLabel('Иванов Иван Иванович','current','thumb','ABC123','01.12.2025','01.12.2026')
        text=reader(stamp_pages([row],0,preview=False)).pages[0].extract_text()
        for field in ('ДОКУМЕНТ ПОДПИСАН ЭЛЕКТРОННОЙ ПОДПИСЬЮ','ABC123','Иванов Иван Иванович','01.12.2025','01.12.2026'):
            self.assertIn(field,text)
    def test_same_nested_parent_and_named_detached_signatures(self):
        with TemporaryDirectory() as d:
            root=Path(d); inputs=root/'input'; group=inputs/'Пакет'/'Вложенная'; group.mkdir(parents=True)
            out=root/'out';out.mkdir()
            p1=group/'Протокол 1.pdf';p2=group/'Протокол 2.pdf'
            for p in (p1,p2):p.write_bytes(fixture())
            sig='Иванов Иван Иванович_Протокол 1.pdf.sig'
            (group/sig).write_bytes(b'old')
            plans,_=plan_batch(inputs,out)
            result=[]
            for item in plans:
                known=(group/sig,) if item.source==p1 else ()
                result.append(sign_into_folder(item.source,ensure_branch(out,item.parents),'detached',lambda _:CMS,
                            folder_name=item.folder,companions=known,signer_name='Иванов Иван Иванович'))
            self.assertEqual({p.parent.relative_to(out) for p in result},{Path('Пакет/Вложенная')})
            self.assertEqual((result[0]/sig).read_bytes(),b'old')
            self.assertEqual((result[0]/'Иванов Иван Иванович_Протокол 1.pdf_2.sig').read_bytes(),CMS)
            self.assertEqual((result[1]/'Иванов Иван Иванович_Протокол 2.pdf.sig').read_bytes(),CMS)
