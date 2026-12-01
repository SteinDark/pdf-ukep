import tempfile
import unittest
from pathlib import Path
from queue import Queue
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app import Window
from batchfolders import plan_batch
from pdfsign import reader
from test_pdfsign import fixture


class PackageFlow(unittest.TestCase):
    def test_confirmed_package_stamps_and_signs_final_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/'source'; source.mkdir()
            nested=source/'project'; nested.mkdir()
            incoming=nested/'doc.pdf'; incoming.write_bytes(fixture())
            out=root/'result'; out.mkdir()
            selected,hold=plan_batch(source,out)
            window=SimpleNamespace(busy=False,update_gate=False,root=None,events=Queue(),
                stop=Event(),stamp=Mock(),diagnostics=False,auto_clear_sign=Mock(),
                clear_log=Mock(),status=Mock(),worker=lambda fn, _key:fn())
            window.stamp.get.return_value=True
            window.auto_clear_sign.get.return_value=True
            cert={'subject':'Synthetic Signature','thumb':'A'*40,'serial':'B1',
                  'valid_from':'01.01.2026','until':'01.01.2027'}
            signed=[]
            def sign(_,payload,**_options):
                signed.append(payload)
                return b'\x30\x03\x02\x01\x01'
            with patch('app.choose_documents',return_value=selected), \
                 patch('app.messagebox.askokcancel',return_value=False), \
                 patch('app.sign_with',side_effect=sign):
                Window.confirm_batch(window,selected,hold,out,cert,'detached')
                self.assertEqual(list(out.iterdir()),[])
            with patch('app.choose_documents',return_value=selected), \
                 patch('app.messagebox.askokcancel',return_value=True), \
                 patch('app.sign_with',side_effect=sign):
                Window.confirm_batch(window,selected,hold,out,cert,'detached')
            batches=list(out.iterdir())
            self.assertEqual(len(batches),1)
            self.assertRegex(batches[0].name,r'^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d$')
            final=batches[0]/'project'/'doc'
            self.assertEqual([f.name for f in final.glob('*.pdf')],['doc.pdf'])
            self.assertEqual(len(list(final.glob('*.sig'))),1)
            self.assertEqual(signed,[(final/'doc.pdf').read_bytes()])
            self.assertGreater(len(reader(signed[0]).pages),len(reader(fixture()).pages))
            self.assertEqual(incoming.read_bytes(),fixture())

    def test_folder_buttons_reuse_their_own_last_location(self):
        window=SimpleNamespace(root=object(),inp=Mock(),out=Mock())
        window.inp.get.return_value='C:/previous-source'
        window.out.get.return_value='C:/previous-destination'
        with patch('app.filedialog.askdirectory',return_value=None) as picker, patch('app.save_paths') as save:
            Window.folder(window,window.inp)
            self.assertEqual(picker.call_args.kwargs['initialdir'],'C:/previous-source')
            save.assert_not_called()
            picker.return_value=r'C:\New'
            Window.folder(window,window.out)
            self.assertEqual(picker.call_args.kwargs['initialdir'],'C:/previous-destination')
            window.out.set.assert_called_once_with(r'C:\New')
            save.assert_called_once()
