import unittest
from unittest.mock import patch
from app import sign_with, b64
class Timing(unittest.TestCase):
    def test_stage_times_without_private_data(self):
        log=[]
        thumb='A'*40
        cms=b'detached-cms'
        with patch('app.cades_worker',return_value=cms) as sign, patch('app.provider', return_value={
            'trusted':True,'items':[{'thumb':thumb}], 'signature_ms':3,'trust_ms':405}) as verify:
            self.assertEqual(sign_with(thumb,b'Private PDF',report=log.append),cms)
        sign.assert_called_once_with('sign',thumb,b'Private PDF')
        verify.assert_called_once_with('verify',data=b64(b'Private PDF'),cms=b64(cms))
        self.assertEqual(len(log),2)
        self.assertRegex(log[0],r'^DIAG sign=\d+ ms \(ok\)$')
        self.assertRegex(log[1],r'^DIAG verify=\d+ ms \(ok\); integrity=3 ms; trust=405 ms$')
    def test_signing_failure_logged_but_not_suppressed(self):
        log=[]
        with patch('app.cades_worker',side_effect=RuntimeError('sensitive details')),patch('app.provider') as verify:
            with self.assertRaisesRegex(RuntimeError,'sensitive details'):
                sign_with('A'*40,b'pdf',report=log.append)
        verify.assert_not_called()
        self.assertRegex(log[0],r'^DIAG sign=\d+ ms \(error\)$')
    def test_untrusted_result_still_rejected(self):
        log=[]
        with patch('app.cades_worker',return_value=b'cms'),patch('app.provider',return_value={
            'trusted':False,'items':[],'signature_ms':5,'trust_ms':1500}):
            with self.assertRaises(RuntimeError):
                sign_with('A'*40,b'pdf',report=log.append)
        self.assertRegex(log[-1],r'^DIAG verify=\d+ ms \(error\); integrity=5 ms; trust=1500 ms$')
