import tempfile, unittest
from pathlib import Path
from test_pdfsign import fixture
from pdfsign import sign_into_folder

CMS=b'\x30\x03\x02\x01\x01'
class Folders(unittest.TestCase):
    def test_detached_pair_and_collision(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); inp=root/'in'; inp.mkdir(); out=root/'out'; out.mkdir()
            src=inp/'Договор.pdf'; src.write_bytes(fixture())
            folder=sign_into_folder(src,out,'detached',lambda data:CMS)
            self.assertEqual(folder.name,'Договор')
            self.assertEqual({p.name for p in folder.iterdir()},{'Договор.pdf','Договор.pdf.sig'})
            self.assertEqual((folder/src.name).read_bytes(),src.read_bytes())
            self.assertEqual((folder/(src.name+'.sig')).read_bytes(),CMS)
            with self.assertRaises(FileExistsError):
                sign_into_folder(src,out,'detached',lambda data:self.fail('collision signed'))
            (inp/'Ошибка.pdf').write_bytes(fixture())
            with self.assertRaises(RuntimeError):
                sign_into_folder(inp/'Ошибка.pdf',out,'detached',lambda data:(_ for _ in ()).throw(RuntimeError('provider failed')))
            self.assertEqual([p.name for p in out.iterdir()],['Договор'])
            other=inp/'Приказ.pdf'; other.write_bytes(fixture())
            f=sign_into_folder(other,out,'embedded',lambda data:CMS)
            self.assertEqual([p.name for p in f.iterdir()],['Приказ_signed.pdf'])


class RaceTest(unittest.TestCase):
    def test_does_not_replace_occupied_directory_at_publication(self):
        with tempfile.TemporaryDirectory() as root:
            folder=Path(root)
            src=folder/'doc.pdf'
            src.write_bytes(fixture())
            output=folder/'out'
            output.mkdir()
            def signer(_):
                (output/'doc').mkdir()
                return CMS
            with self.assertRaises(FileExistsError):
                sign_into_folder(src,output,'detached',signer)
            self.assertEqual(list(output.iterdir()),[output/'doc'])
            self.assertEqual(list((output/'doc').iterdir()),[])
