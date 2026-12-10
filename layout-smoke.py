from tkinter import Tk, ttk
from pathlib import Path
import sys
import os
if len(sys.argv) == 2:
    sys.path.insert(0, str(Path(sys.argv[1])))
from app import Window

def find(w):
    for c in w.winfo_children():
        yield c
        yield from find(c)

root = Tk()
try:
    root.tk.call('tk','scaling',float(os.environ.get('LAYOUT_SCALING','2.0')))
    window = Window(root)
    root.geometry(os.environ.get('LAYOUT_SIZE','700x470')+'+20000+20000')
    book = next(w for w in find(root) if isinstance(w,ttk.Notebook))
    for key,title in (('sign','Подписание'),('verify','Проверка')):
        book.select(next(tab for tab in book.tabs() if book.tab(tab,'text')==title))
        root.update()
        tab = root.nametowidget(book.select())
        btn = next(w for w in find(tab) if isinstance(w,ttk.Button) and w.cget('text')=='Очистить лог')
        assert btn.winfo_ismapped(), (key,'hidden')
        assert btn.winfo_height() >= btn.winfo_reqheight(), (key,'clipped')
        assert btn.winfo_rooty() + btn.winfo_height() <= root.winfo_rooty() + root.winfo_height(), key
        assert window.loggers[key].winfo_height() >= 30, key
        window.log(key,'test')
        btn.invoke()
        assert not window.loggers[key].get('1.0','end-1c')
    book.select(window.merge_tab)
    root.update()
    for button in (window.merge_tab.add_button,window.merge_tab.sign_button):
        assert button.winfo_ismapped()
        assert button.winfo_height() >= button.winfo_reqheight()
        assert button.winfo_rooty() + button.winfo_height() <= root.winfo_rooty() + root.winfo_height()
    assert window.auto_clear_sign.get()
    print('COMPACT_WINDOW_FOOTERS_OK')
finally:
    root.destroy()
