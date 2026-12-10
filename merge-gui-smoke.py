"""Drive both merge actions through the existing Tk window."""

import tempfile
import time
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

import app
from pdfsign import inspection, reader


def await_result(root, window, path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        root.update()
        if path.is_file() and not window.busy:
            return path.read_bytes()
        time.sleep(0.02)
    raise AssertionError(window.merge_tab.status.get())


root = tk.Tk()
root.withdraw()
with tempfile.TemporaryDirectory() as directory:
    base = Path(directory)
    first, second = base / 'А.txt', base / 'Б.txt'
    first.write_text('Первый файл', encoding='utf-8')
    second.write_text('Второй файл', encoding='utf-8')
    signed, plain = base / 'signed.pdf', base / 'plain.pdf'
    cert = dict(subject='Тестовый сертификат', issuer='Тест', until='01.01.2099', thumb='0' * 40)
    with patch.object(app, 'provider', return_value={'items': [cert]}), \
         patch.object(app, 'sign_with', return_value=b'\x30\x03\x02\x01\x01') as signer, \
         patch('tkinter.filedialog.askopenfilenames', return_value=(str(first), str(second))), \
         patch('tkinter.filedialog.asksaveasfilename', side_effect=(str(signed), str(plain))):
        window = app.Window(root, update_enabled=False)
        tab = window.merge_tab
        window.book.select(tab)
        window.events.put(('certs', [cert]))
        window.pump()
        tab.combo.current(0)
        assert window.combo.current() == 0, 'The certificate selection must be shared.'
        tab.add_button.invoke()
        tab.files.selection_set(tab.files.get_children()[1])
        tab.move(-1)
        tab.sign_button.invoke()
        result = await_result(root, window, signed)
        assert [page.extract_text().strip() for page in reader(result).pages] == ['Второй файл', 'Первый файл']
        assert len(inspection(result)) == 1
        signer.assert_called_once()
        tab.merge_button.invoke()
        result = await_result(root, window, plain)
        assert not inspection(result)
        signer.assert_called_once()
root.destroy()
print('MERGE_GUI_OK')
