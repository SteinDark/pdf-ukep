from app import choose_documents, Window
from batchfolders import BatchItem
from pathlib import Path
from tkinter import Tk,Toplevel,ttk
root=Tk();root.geometry('1x1+20000+20000');root.update()
items=[BatchItem(Path('one.pdf'),('A',),'one'),BatchItem(Path('two.pdf'),('A','B'),'two')]
def recurse(w):
    yield w
    for c in w.winfo_children(): yield from recurse(c)
fail=[]
def act():
    try:
        live=[w for w in recurse(root) if isinstance(w,Toplevel)][0]
        tree=[w for w in recurse(live) if isinstance(w,ttk.Treeview)][0]
        buttons={w.cget('text'):w for w in recurse(live) if isinstance(w,ttk.Button)}
        initial=tree.item('0','image'); assert initial and tree.item('1','image')==initial,'default'
        boxes=tree.bbox('0','file'); assert boxes,'bbox'
        x,y,w,h=boxes
        tree.event_generate('<Button-1>',x=x+w//2,y=y+h//2)
        assert tree.item('0','image')!=initial,'toggle'
        buttons['Продолжить'].invoke()
    except Exception as ex:
        fail.append(ex)
        for w in root.winfo_children():w.destroy()
root.after(100,act)
try:
    assert choose_documents(root,items)==[items[1]], fail
    print('CHECKBOX_SELECTION_OK')
    app=Window(root)
    clears=[w for w in recurse(root) if isinstance(w,ttk.Button) and w.cget('text')=='Очистить лог']
    assert len(clears)==2
    for key in ('sign','verify'):app.log(key,'sentinel')
    for btn in clears:btn.invoke()
    for key in ('sign','verify'):
        assert not app.loggers[key].get('1.0','end-1c') and app.loggers[key].cget('state')=='disabled'
    print('CLEAR_BOTH_LOGS_OK')
    from unittest.mock import patch
    assert app.auto_clear_sign.get() is True
    cert={'subject':'Test'}
    def log_sign():return app.loggers['sign'].get('1.0','end-1c')
    with patch('app.choose_documents',return_value=items), patch.object(app,'worker') as worker:
        app.log('sign','old sign');app.log('verify','old verify')
        with patch('app.messagebox.askokcancel',return_value=False):
            app.confirm_batch(items,'hold',Path('out'),cert,'detached')
            assert 'old sign' in log_sign() and not worker.called
        with patch('app.messagebox.askokcancel',return_value=True):
            app.confirm_batch(items,'hold',Path('out'),cert,'detached')
            assert not log_sign() and worker.called
            assert 'old verify' in app.loggers['verify'].get('1.0','end-1c')
            app.auto_clear_sign.set(False);app.log('sign','keep me')
            app.confirm_batch(items,'hold',Path('out'),cert,'detached')
            assert 'keep me' in log_sign()
    print('AUTO_CLEAR_DEFAULT_AND_CONFIRMED_BATCH_OK')
finally:root.destroy()
