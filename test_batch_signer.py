import unittest
from unittest.mock import patch,Mock
import base64
import app

class BatchSigner(unittest.TestCase):
    def test_signs_via_one_lazy_transport_and_checks_each_payload(self):
        thumb='A'*40
        cms=b'\x30\x03\x02\x01\x01'
        pipe=Mock()
        pipe.exchange.return_value=b'CMS|'+base64.b64encode(cms)+b'\r\n'
        with patch('app.SignatureSession',return_value=pipe) as factory, patch('app.provider',return_value={
                'trusted':True,'items':[{'thumb':thumb}]}) as verify:
            with app.cades_batch():
                factory.assert_not_called()
                self.assertEqual(app.sign_with(thumb,b'first'),cms)
                self.assertEqual(app.sign_with(thumb,b'second'),cms)
            self.assertEqual(factory.call_count,1)
        self.assertEqual([a.args[0] for a in pipe.exchange.call_args_list],
                         [thumb.encode()+b'|'+base64.b64encode(data) for data in (b'first',b'second')])
        self.assertEqual(verify.call_count,2)
        pipe.close.assert_called_once()

    def test_native_error_does_not_retry_same_signing_operation(self):
        pipe=Mock()
        pipe.exchange.return_value=b'ERROR|sign|80090016\r\n'
        with patch('app.SignatureSession',return_value=pipe), patch('app.provider') as verify, patch('app.subprocess.run') as fallback:
            with app.cades_batch():
                with self.assertRaisesRegex(RuntimeError,'80090016'):
                    app.sign_with('A'*40,b'file')
                pipe.exchange.assert_called_once()
            verify.assert_not_called()
            fallback.assert_not_called()

    def test_rejects_bad_thumbprint_before_opening_transport(self):
        with patch('app.SignatureSession') as factory:
            with app.cades_batch():
                with self.assertRaises(ValueError):
                    app.cades_worker('sign','0'*40+'\n',b'file')
            factory.assert_not_called()

    def test_real_cscript_pipe_reuses_the_selected_signer(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import os
        with TemporaryDirectory() as tmp:
            source=Path(app.__file__).with_name('signer.vbs').read_text(encoding='ascii')
            source=source.replace('CreateObject("CAdESCOM.Store")','CreateFixtureStore()')
            source=source.replace('CreateObject("CAdESCOM.CPSigner")','CreateFixtureSigner()')
            source=source.replace('CreateObject("CAdESCOM.CadesSignedData")','CreateFixtureData()')
            source=source.replace('signer.Certificate = cert','Set signer.Certificate = cert')
            a=source.index('    Set entries = store.Certificates')
            b=source.index('    Next',a)+len('    Next')
            source=source[:a]+'    Set cert = New FixtureCert\n    matchCount = 1'+source[b:]
            source+='''
Dim initialized
Function CreateFixtureStore()
    If initialized Then Call Fail("fixture", "REOPENED")
    initialized = True
    Set CreateFixtureStore = New FixtureStore
End Function
Function CreateFixtureSigner()
    Set CreateFixtureSigner = New FixtureSigner
End Function
Function CreateFixtureData()
    Set CreateFixtureData = New FixtureData
End Function
Class FixtureStore
    Sub Open(a, b, c)
    End Sub
    Sub Close()
    End Sub
    Property Get Certificates()
        Dim entry
        Set entry = New FixtureCert
        Certificates = Array(entry)
    End Property
End Class
Class FixtureCert
    Property Get Thumbprint()
        Thumbprint = String(40, "A")
    End Property
    Property Get ValidFromDate()
        ValidFromDate = DateAdd("d", -1, Now)
    End Property
    Property Get ValidToDate()
        ValidToDate = DateAdd("d", 1, Now)
    End Property
End Class
Class FixtureSigner
    Public Certificate, CheckCertificate, Options
End Class
Class FixtureData
    Public Content, ContentEncoding
    Function SignCades(signer, kind, detached, enc)
        If signer.CheckCertificate <> True Then Call Fail("fixture", "UNSAFE")
        If kind <> 1 Or detached <> True Or enc <> 0 Then Call Fail("fixture", "BAD_FORMAT")
        If ContentEncoding <> 1 Then Call Fail("fixture", "BAD_CONTENT_ENCODING")
        SignCades = Content
    End Function
End Class
'''
            private=Path(tmp)/'fixture.vbs'; private.write_text(source,encoding='ascii')
            cmd=[str(Path(os.environ['SystemRoot'])/'System32/cscript.exe'),'//nologo','//B',str(private),'batch']
            # Drive the real pipe one request at a time: cscript must reply before EOF.
            with app.SignatureSession(cmd) as session:
                def exchange(req):
                    import threading
                    answer=[]
                    def work():
                        try: answer.append(session.exchange(req))
                        except Exception as exc: answer.append(exc)
                    worker=threading.Thread(target=work,daemon=True);worker.start();worker.join(5)
                    self.assertFalse(worker.is_alive(),'cscript did not reply while stdin was open')
                    if isinstance(answer[0],Exception):raise answer[0]
                    return answer[0].strip()
                thumb=b'A'*40
                self.assertEqual(exchange(thumb+b'|Zmlyc3Q='),b'CMS|Zmlyc3Q=')
                self.assertEqual(exchange(thumb+b'|c2Vjb25k'),b'CMS|c2Vjb25k')
                self.assertEqual(exchange(b'B'*40+b'|dGhpcmQ='),b'ERROR|input|WRONG_BATCH_CERTIFICATE')
