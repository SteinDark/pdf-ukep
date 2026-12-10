import base64, json, os, queue, re, subprocess, sys, threading, webbrowser
import updates
from contextlib import contextmanager
from time import perf_counter
from types import SimpleNamespace
from datetime import datetime
import ui_theme
from update_public_key import PUBLIC
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from batchfolders import plan_batch,ensure_branch,resolve_companions,create_batch_root
from folder_prefs import load_paths,save_paths
from merge_pdf import assemble
from merge_tab import MergeTab
from stamp_info import SignerLabel,clean_name,collect_previous
from stamp_pdf import stamp_pages,visible_copy
from pdfsign import (LIMIT,bounded_read,hold_copy,inspection,normalize_sig,
                     sign_into_folder,sign_replacement,SigningRestricted)

_provider_context=threading.local()


def provider_command(server=False):
    script=Path(__file__).with_name('provider.ps1').read_text(encoding='utf-8-sig')
    local_source=str(Path(__file__).with_name('local_trust.cs').resolve()).replace("'","''")
    script='& {\n'+script+"\n} -LocalTrustSource '"+local_source+"'"+(' -Server' if server else '')
    ps=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    encoded=base64.b64encode(script.encode('utf-16le')).decode()
    if getattr(sys,'frozen',False):
        import ctypes
        ctypes.windll.kernel32.SetDllDirectoryW(None)
    return [str(ps),'-NoProfile','-NoLogo','-STA','-EncodedCommand',encoded]


class SignatureSession:
    """One private, bounded pipe process for the current batch."""
    def __init__(self,command=None):
        self.command=command
        self.child=None
        self.requests=queue.Queue()
        self.responses=queue.Queue()

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()

    def close(self):
        child=self.child
        self.child=None
        if child is not None:
            self.requests.put(None)
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)

    def exchange(self,data):
        if self.child is None:
            child=subprocess.Popen(self.command or provider_command(server=True),stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
            self.child=child
            self.requests=requests=queue.Queue()
            self.responses=responses=queue.Queue()
            def pipe():
                try:
                    with child.stdin,child.stdout:
                        while True:
                            request=requests.get()
                            if request is None:
                                return
                            child.stdin.write(request+b'\n')
                            child.stdin.flush()
                            result=child.stdout.readline(4*1024*1024+1)
                            if not result or not result.endswith(b'\n') or len(result)>4*1024*1024:
                                raise OSError('Invalid verification response')
                            responses.put(result)
                except OSError:
                    responses.put(None)
            threading.Thread(target=pipe,daemon=True).start()
        self.requests.put(data)
        try:
            response=self.responses.get(timeout=600)
        except queue.Empty:
            self.close()
            raise RuntimeError('КриптоПро не ответил за 10 минут.') from None
        if response is None:
            self.close()
            raise RuntimeError('Процесс проверки подписи завершился без результата.')
        return response


@contextmanager
def provider_batch():
    if getattr(_provider_context,'session',None) is not None:
        yield
        return
    with SignatureSession() as session:
        _provider_context.session=session
        try:
            yield
        finally:
            del _provider_context.session


def provider(operation, **args):
    data=json.dumps({'operation':operation,**args}).encode()
    session=getattr(_provider_context,'session',None)
    if session is not None and operation in ('verify','match','describe'):
        stdout=session.exchange(data)
        status=0
    else:
        try:
            run=subprocess.run(provider_command(),input=data,capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW,timeout=600,check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError('КриптоПро не ответил за 10 минут.') from None
        stdout=run.stdout
        status=run.returncode
    try: result=json.loads(stdout.decode('utf-8-sig').strip())
    except (UnicodeError,ValueError): raise RuntimeError('КриптоПро не вернул результат. Проверьте установку CSP и CAdES.') from None
    if status or not result.get('ok'):
        stage={'context':'подключение к КриптоПро','certificate':'выбор сертификата','sign':'подписание',
               'verify':'контроль созданной подписи','signature':'криптографическая проверка','trust':'проверка сертификата'}
        code=result.get('code','')
        raise RuntimeError(f"{stage.get(result.get('stage'),'КриптоПро')}: ошибка {code}.")
    return result

def b64(data): return base64.b64encode(data).decode('ascii')
@contextmanager
def cades_batch():
    if getattr(_provider_context,'signing',None) is not None:
        yield
        return
    session=SimpleNamespace(pipe=None,thumb=None)
    _provider_context.signing=session
    try:
        yield
    finally:
        del _provider_context.signing
        if session.pipe is not None:
            session.pipe.close()


def cades_worker(verb,thumb,payload=None):
    if not re.fullmatch(r'[0-9A-Fa-f]{40}',thumb):
        raise ValueError('Invalid certificate thumbprint')
    script=Path(__file__).with_name('signer.vbs')
    engine=Path(os.environ['SystemRoot'])/'System32/cscript.exe'
    cmd=[str(engine),'//nologo','//B',str(script)]
    batch=getattr(_provider_context,'signing',None) if verb=='sign' else None
    if batch is not None:
        if not payload:
            raise ValueError('Empty signing payload')
        thumb=thumb.upper()
        if batch.thumb is None:
            batch.thumb=thumb
        elif batch.thumb!=thumb:
            raise ValueError('Unexpected signer for this batch')
        if batch.pipe is None:
            batch.pipe=SignatureSession(cmd+['batch'])
        try:
            stdout=batch.pipe.exchange(thumb.encode('ascii')+b'|'+base64.b64encode(payload))
            status=0
        except (OSError,RuntimeError):
            batch.pipe.close()
            batch.pipe=None
            raise
    else:
        lines=[verb,thumb]
        if payload is not None: lines.append(b64(payload))
        try:
            run=subprocess.run(cmd,input=('\r\n'.join(lines)+'\r\n').encode('ascii'),
                               capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,
                               timeout=600,check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError('КриптоПро не ответил за 10 минут.') from None
        stdout=run.stdout
        status=run.returncode
    result=stdout.decode('ascii',errors='replace').strip()
    if status or result.startswith('ERROR|'):
        if batch is not None:
            batch.pipe.close()
            batch.pipe=None
        fields=result.split('|')
        if len(fields)==3 and fields[0]=='ERROR':
            stage={'create_store':'загрузка КриптоПро','open_store':'открытие хранилища',
                   'find_certificate':'поиск сертификата','select_certificate':'выбор сертификата',
                   'sign':'подписание'}
            raise RuntimeError(f"{stage.get(fields[1],'КриптоПро')}: ошибка {fields[2]}.")
        raise RuntimeError('Не удалось запустить компонент подписи КриптоПро.')
    if verb=='probe' and result=='PROBE_OK': return
    if not result.startswith('CMS|'): raise RuntimeError('КриптоПро не вернул подпись.')
    return normalize_sig(base64.b64decode(result[4:],validate=True))

def _timing_line(report,stage,started,ok,details=''):
    if report is not None:
        report(f"DIAG {stage}={round((perf_counter()-started)*1000)} ms ({'ok' if ok else 'error'}){details}")


def sign_with(thumb,data,*,report=None):
    started=perf_counter(); ok=False
    try:
        cms=cades_worker('sign',thumb,data)
        ok=True
    finally:
        _timing_line(report,'sign',started,ok)
    started=perf_counter(); ok=False; details=''
    try:
        check=provider('verify',data=b64(data),cms=b64(cms))
        if all(type(check.get(k)) is int for k in ('signature_ms','trust_ms')):
            details=f"; integrity={check['signature_ms']} ms; trust={check['trust_ms']} ms"
            route=check.get('trust_route')
            if route in ('local','local_then_windows','local_rejected','windows_only'):
                details+=f"; route={route}"
        if (not check['trusted'] or len(check['items'])!=1
                or check['items'][0]['thumb'].upper()!=thumb.upper()):
            raise RuntimeError('Созданная подпись не прошла проверку доверия или подписанта.')
        ok=True
        return cms
    finally:
        _timing_line(report,'verify',started,ok,details)


def match_companion(data,signature):
    try:
        return provider('match',data=b64(data),cms=b64(normalize_sig(signature)))['matched']
    except (ValueError,RuntimeError):
        return False

def verification(payload,cms):
    result=provider('verify',data=b64(payload),cms=b64(cms))
    signers='; '.join(c['subject'] for c in result['items'])
    return ('Подпись и сертификат проверены' if result['trusted'] else
            f"Подпись совпадает, доверие к сертификату не подтверждено ({result.get('code','')})"),signers

def choose_documents(parent,files):
    dialog=tk.Toplevel(parent)
    dialog.title('Какие PDF подписать')
    dialog.transient(parent);dialog.geometry('720x400');dialog.minsize(540,320)
    frame=ttk.Frame(dialog,padding=10);frame.pack(fill='both',expand=True)
    ttk.Label(frame,text='Выберите документы',font=('Segoe UI',12,'bold')).pack(anchor='w')
    ttk.Label(frame,text='Щёлкните по строке, чтобы отметить или снять выбор.').pack(anchor='w',pady=(3,8))
    bar=ttk.Frame(frame);bar.pack(side='bottom',fill='x',pady=(6,0))
    body=ttk.Frame(frame);body.pack(fill='both',expand=True)
    style=ttk.Style(dialog)
    style.configure('PdfBatch.Treeview',rowheight=max(26, int(14 * float(dialog.tk.call('tk','scaling')))),font=('Segoe UI',10))
    listing=ttk.Treeview(body,columns=('file',),show='tree headings',selectmode='browse',style='PdfBatch.Treeview')
    listing.heading('#0',text='Выбор');listing.column('#0',width=70,minwidth=65,stretch=False,anchor='center')
    listing.heading('file',text='Путь относительно исходной папки');listing.column('file',width=620)
    def icon(selected):
        pic=tk.PhotoImage(master=dialog,width=16,height=16)
        pic.put('#536983',to=(0,0,16,16))
        pic.put('#236BC4' if selected else '#F9FCFF',to=(1,1,15,15))
        if selected:
            for x,y in [(3,7),(4,8),(5,9),(6,10),(7,9),(8,8),(9,7),(10,6),(11,5)]:
                pic.put('#FFFFFF',to=(x,y,x+2,y+2))
        return pic
    checked,unchecked=icon(True),icon(False)
    sy=ttk.Scrollbar(body,command=listing.yview);sy.pack(side='right',fill='y')
    listing.configure(yscrollcommand=sy.set)
    listing.pack(side='left',fill='both',expand=True)
    marks=set(range(len(files)))
    for i,item in enumerate(files):
        label=str(Path(*item.parents,item.source.name))
        listing.insert('','end',iid=str(i),image=checked,values=(label,))
    result=[];count=tk.StringVar()
    def repaint():
        count.set(f'Выбрано: {len(marks)} из {len(files)}')
        accept.configure(state='normal' if marks else 'disabled')
    def change(i):
        if not i:return
        index=int(i)
        if index in marks:marks.remove(index)
        else:marks.add(index)
        listing.item(i,image=checked if index in marks else unchecked)
        repaint()
    def mouse(ev):
        i=listing.identify_row(ev.y)
        if i:
            listing.focus(i);listing.focus_set();change(i)
            return 'break'
    def space(ev):
        change(listing.focus())
        return 'break'
    listing.bind('<Button-1>',mouse);listing.bind('<space>',space)
    def all_marks(yes):
        marks.clear()
        if yes:marks.update(range(len(files)))
        for i in range(len(files)):listing.item(str(i),image=checked if yes else unchecked)
        repaint()
    def done():
        result.extend(files[i] for i in sorted(marks))
        dialog.destroy()
    ttk.Button(bar,text='Отметить все',command=lambda:all_marks(True)).pack(side='left')
    ttk.Button(bar,text='Снять все',command=lambda:all_marks(False)).pack(side='left',padx=6)
    ttk.Label(bar,textvariable=count).pack(side='left',padx=6)
    accept=ttk.Button(bar,text='Продолжить',command=done,style='Primary.TButton');accept.pack(side='right')
    ttk.Button(bar,text='Отмена',command=dialog.destroy).pack(side='right',padx=6)
    repaint()
    listing.focus('0');listing.focus_set()
    dialog.bind('<Escape>',lambda e:dialog.destroy())
    dialog.grab_set();parent.wait_window(dialog)
    return result



class Window:
    def __init__(self,root,update_enabled=None):
        self.root=root;
        self.diagnostics='--diagnostics' in sys.argv[1:]
        self.update_enabled=getattr(sys,'frozen',False) if update_enabled is None else update_enabled
        self.update_gate=self.update_enabled
        self.update_running=False
        self.update_installing=False
        self.pending_update=None
        self.initial_refresh_pending=True
        self.events=queue.Queue();self.stop=threading.Event()
        self.busy=False; self.certs=[]; self.loggers={}
        root.title(f'Подпись PDF • УКЭП {updates.VERSION}');root.geometry('820x520');root.minsize(700,470)
        root.iconbitmap(default=str(Path(__file__).with_name('pdf-ukep.ico')))
        ui_theme.configure(root)
        root.protocol('WM_DELETE_WINDOW',self.close)
        last_input,last_output=load_paths()
        self.inp=tk.StringVar(value=last_input);self.out=tk.StringVar(value=last_output);self.mode=tk.StringVar(value='Встроенная в PDF');self.stamp=tk.BooleanVar(value=False);self.auto_clear_sign=tk.BooleanVar(value=True)
        book=ttk.Notebook(root,padding=0);book.pack(fill='both',expand=True,padx=12,pady=10)
        book.enable_traversal()
        self.book=book
        sign=ttk.Frame(book,padding=(12,8));ver=ttk.Frame(book,padding=(12,8))
        self.certificate=tk.StringVar()
        self.merge_tab=MergeTab(book,self.certificate,self.stamp,self.refresh,self.begin_merge)
        book.add(sign,text='Подписание');book.add(self.merge_tab,text='Объединение');book.add(ver,text='Проверка')
        if self.update_enabled:
            self.update_tab=ttk.Frame(book,padding=12)
            book.add(self.update_tab,text='Обновления')
            ui_theme.heading(self.update_tab,'Обновления программы','GitHub Releases')
            ttk.Label(self.update_tab,text=f'Текущая версия: {updates.VERSION}',style='Section.TLabel').pack(anchor='w',pady=(2,0))
            self.update_status=tk.StringVar(value='Проверка обновлений…')
            ttk.Label(self.update_tab,textvariable=self.update_status,style='Status.TLabel').pack(fill='x',pady=(10,8))
            self.update_button=ttk.Button(self.update_tab,text='Проверить обновления',
                                          command=self.update_click,style='Primary.TButton')
            self.update_button.pack(anchor='w')
        self.about_tab=ttk.Frame(book,padding=12)
        book.add(self.about_tab,text='О программе')
        ui_theme.heading(self.about_tab,'Подпись PDF • УКЭП','Windows x64')
        ttk.Label(self.about_tab,text=f'Версия {updates.VERSION}  ·  Автор: SteinDark',
                  style='Section.TLabel').pack(anchor='w',pady=(2,10))
        ttk.Label(self.about_tab,text='Объединение файлов, пакетное подписание PDF и проверка электронных подписей.\n'
                  'Поддерживаются подписи внутри PDF и отдельные файлы SIG.',
                  style='Status.TLabel',justify='left',wraplength=580).pack(fill='x',pady=(0,8))
        ttk.Label(self.about_tab,text='Для подписания нужны КриптоПро CSP, CAdES и доступ к закрытому ключу.',
                  style='Muted.TLabel',wraplength=580).pack(anchor='w',pady=(0,12))
        ttk.Button(self.about_tab,text='Репозиторий на GitHub',command=self.open_project).pack(anchor='w')
        ui_theme.heading(sign,'Пакетное подписание','УКЭП')
        self.row(sign,'Исходные PDF',self.inp,lambda:self.folder(self.inp))
        self.row(sign,'Результаты',self.out,lambda:self.folder(self.out))
        line=ttk.Frame(sign);line.pack(fill='x',pady=3)
        ttk.Label(line,text='Формат',width=17).pack(side='left')
        ttk.Combobox(line,textvariable=self.mode,state='readonly',width=34,
                     values=('Встроенная в PDF','Отдельный SIG')).pack(side='left')
        ttk.Checkbutton(line,text='Плашка с подписантами',variable=self.stamp).pack(side='left',padx=12)
        line=ttk.Frame(sign);line.pack(fill='x',pady=3)
        ttk.Label(line,text='Сертификат',width=17).pack(side='left')
        self.combo=ttk.Combobox(line,state='readonly',textvariable=self.certificate);self.combo.pack(side='left',fill='x',expand=True)
        ttk.Button(line,text='Обновить',command=self.refresh).pack(side='left',padx=(8,0))
        line=ttk.Frame(sign);line.pack(fill='x',pady=(5,4))
        self.start=ttk.Button(line,text='Подписать папку',command=self.begin_sign,style='Primary.TButton');self.start.pack(side='left')
        self.cancel=ttk.Button(line,text='Остановить после текущего',command=self.stop.set,state='disabled')
        self.cancel.pack(side='left',padx=8)
        self.status=tk.StringVar(value='Готово к выбору папок.')
        ttk.Label(line,textvariable=self.status,style='Muted.TLabel').pack(side='right')
        self.logs(sign,'sign')
        ui_theme.heading(ver,'Проверка подписи','PDF / SIG')
        self.vpdf=tk.StringVar(); self.vsig=tk.StringVar()
        self.row(ver,'Документ PDF',self.vpdf,lambda:self.file(self.vpdf,[('PDF','*.pdf')]))
        self.row(ver,'Отдельный SIG',self.vsig,lambda:self.file(self.vsig,[('Подпись','*.sig *.sgn *.p7s'),('Все файлы','*')]))
        ttk.Label(ver,text='Для встроенной подписи оставьте поле SIG пустым.',style='Muted.TLabel').pack(anchor='w',pady=5)
        line=ttk.Frame(ver);line.pack(fill='x',pady=4)
        self.verify_button=ttk.Button(line,text='Проверить',command=self.begin_verify,style='Primary.TButton');self.verify_button.pack(side='left')
        ttk.Button(line,text='Очистить SIG',command=lambda:self.vsig.set('')).pack(side='left',padx=8)
        self.logs(ver,'verify')
        root.after(100,self.pump)
        self.sync_actions()
        if self.update_enabled:
            root.after(0,self.check_updates)
        else:
            root.after(200,self.refresh)

    def open_project(self):
        url=f'https://github.com/{updates.REPO}'
        try:
            opened=webbrowser.open(url)
        except (webbrowser.Error,OSError):
            opened=False
        if not opened:
            messagebox.showinfo('Репозиторий на GitHub',url,parent=self.root)

    def row(self,p,label,var,action):
        f=ttk.Frame(p);f.pack(fill='x',pady=3)
        ttk.Label(f,text=label,width=17).pack(side='left')
        ttk.Entry(f,textvariable=var,state='readonly').pack(side='left',fill='x',expand=True)
        ttk.Button(f,text='Выбрать…',command=action).pack(side='left',padx=(8,0))
    def logs(self,p,key):
        footer=ttk.Frame(p);footer.pack(side='bottom',fill='x',pady=(5,0))
        if key=='sign':
            ttk.Checkbutton(footer,text='Очищать при каждом подписании',variable=self.auto_clear_sign).pack(side='left')
        ttk.Button(footer,text='Очистить лог',command=lambda:self.clear_log(key)).pack(side='right')
        ttk.Label(p,text='Журнал',style='Section.TLabel').pack(anchor='w',pady=(5,3))
        f=ttk.Frame(p);f.pack(fill='both',expand=True)
        box=tk.Text(f,height=1,wrap='word',state='disabled',font=('Segoe UI',9),padx=9,pady=6,
                    background=ui_theme.PANEL,foreground=ui_theme.INK,
                    selectbackground=ui_theme.TINT,selectforeground=ui_theme.INK,
                    relief='flat',highlightthickness=1,highlightbackground=ui_theme.EDGE,
                    highlightcolor=ui_theme.FOCUS)
        sc=ttk.Scrollbar(f,command=box.yview);box.configure(yscrollcommand=sc.set)
        sc.pack(side='right',fill='y');box.pack(side='left',fill='both',expand=True)
        self.loggers[key]=box
    def clear_log(self,key):
        box=self.loggers[key]
        box.configure(state='normal')
        try:box.delete('1.0','end')
        finally:box.configure(state='disabled')
    def log(self,key,msg):
        if key=='merge':
            self.merge_tab.status.set(msg)
            return
        box=self.loggers[key];box.configure(state='normal');box.insert('end',msg+'\n');box.see('end');box.configure(state='disabled')
    def folder(self,v):
        options={'mustexist':True,'parent':self.root}
        if v.get():options['initialdir']=v.get()
        p=filedialog.askdirectory(**options)
        if p:
            v.set(p)
            save_paths(self.inp.get(),self.out.get())
    def file(self,v,types):
        p=filedialog.askopenfilename(filetypes=types)
        if p:v.set(p)
    def sync_actions(self):
        for widget in (self.start,self.verify_button):
            widget.configure(state='disabled' if self.busy or self.update_gate else 'normal')
        self.merge_tab.sync(self.busy or self.update_gate)
        if self.update_enabled:
            self.update_button.configure(state='disabled' if self.busy or self.update_running else 'normal')

    def check_updates(self):
        if self.busy or self.update_running:return
        self.update_running=True
        self.update_gate=True
        self.update_status.set('Проверка обновлений…')
        self.sync_actions()
        cache=updates.app_cache() / 'known-update.json'

        def run():
            try:
                record=updates.check(updates.VERSION,cache,PUBLIC)
            except Exception:
                record=self.pending_update
            self.events.put(('update_check',record))
        threading.Thread(target=run,daemon=True).start()

    def show_update_result(self,record):
        if record is None:
            record=self.pending_update
        self.pending_update=record
        self.update_running=False
        self.update_gate=record is not None
        if record is None:
            self.update_status.set('Нет подтверждённого обновления.')
            self.update_button.configure(text='Проверить обновления')
            if self.initial_refresh_pending:
                self.initial_refresh_pending=False
                self.root.after(0,self.refresh)
        else:
            self.book.select(self.update_tab)
            self.update_status.set(f'Обновление до {record.version} обязательно.')
            self.update_button.configure(text='Обновить и открыть')
        self.sync_actions()

    def update_click(self):
        if self.busy or self.update_running:return
        record=self.pending_update
        if record is None:
            self.check_updates()
            return
        self.update_running=self.update_installing=True
        self.update_status.set('Загрузка и проверка новой версии…')
        self.sync_actions()

        def run():
            try:
                previous=Path(sys.executable).resolve()
                mode=updates.install_mode(previous)
                if mode or previous.parent==updates.managed_dir().resolve():
                    blob=updates.read_limited(updates.app_cache()/'known-update.json',updates.MAX_RECORD)
                    updates.start_managed(record,blob,updates.managed_dir(),PUBLIC)
                else:
                    target=updates.stage(record,previous)
                    cleanup=updates.cleanup_arguments(previous,PUBLIC)
                    updates.start_verified(record,target,cleanup)
            except PermissionError as ex:
                if updates.is_elevated():
                    self.events.put(('update_error','Для обновления откройте программу без прав администратора.'))
                    return
                self.events.put(('update_error','Нет доступа на запись в папку программы. Скачайте новую версию с GitHub и распакуйте её в доступную папку.'))
            except Exception as ex:
                self.events.put(('update_error',str(ex) if isinstance(ex,(ValueError,RuntimeError,FileExistsError)) else
                                 'Не удалось загрузить или запустить обновление. Проверьте доступ к GitHub и повторите попытку.'))
            else:
                self.events.put(('update_restarted',))
        threading.Thread(target=run,daemon=True).start()

    def active(self,yes):
        self.busy=yes
        self.sync_actions()
        self.cancel.configure(state='normal' if yes else 'disabled')
        if not yes:self.status.set('Готово')
    def worker(self,fn,key):
        if self.busy or self.update_gate:return
        self.stop.clear();self.active(True)
        def run():
            try:
                with provider_batch():
                    if key=='sign':
                        with cades_batch():
                            fn()
                    else:
                        fn()
            except Exception as ex:self.events.put(('log',key,str(ex)))
            finally:self.events.put(('idle',))
        threading.Thread(target=run,daemon=True).start()
    def refresh(self):
        if self.busy or self.update_gate:return
        self.status.set('Читаю хранилище сертификатов…')
        def load():
            provider('probe')
            self.events.put(('certs',provider('list')['items']))
        self.worker(load,'sign')
    def close(self):
        if self.update_installing:return
        if self.busy:
            messagebox.showinfo('Идёт проверка','Дождитесь текущего файла или отмените ввод PIN в окне КриптоПро.')
        else:self.root.destroy()
    def pump(self):
        try:
            while True:
                ev=self.events.get_nowait();k,*a=ev
                if k=='log':self.log(*a)
                if k=='idle':self.active(False)
                if k=='update_check':self.show_update_result(a[0])
                if k=='update_error':
                    self.update_running=self.update_installing=False
                    self.update_status.set('Обновление обязательно. Не удалось установить.')
                    self.sync_actions()
                    messagebox.showerror('Обновление',a[0],parent=self.root)
                if k=='shortcut_error':
                    messagebox.showwarning('Ярлык не обновлён',
                        'Не удалось создать или заменить ярлык на рабочем столе. '
                        'Если предыдущая версия была в этой папке, её файл сохранён.',
                        parent=self.root)
                if k=='update_restarted':
                    self.update_running=self.update_installing=False
                    self.root.destroy()
                    return
                if k=='certs':
                    self.certs=a[0]
                    names=[c['subject']+' | '+c['issuer']+' | до '+c['until']+' | '+c['thumb'][-8:] for c in self.certs]
                    self.combo['values']=self.merge_tab.combo['values']=names
                    self.combo.set('')
                    if not self.certs:self.log('sign','В «Личных» Windows не найден действующий ГОСТ‑сертификат с закрытым ключом. Подключите Рутокен и проверьте регистрацию сертификата в КриптоПро.')
                if k=='planned':self.root.after(100,self.confirm_batch,*a)
                if k=='held':self.root.after(100,self.offer_replacements,*a)
                if k=='preview_question':
                    choice,ready=a
                    try:
                        choice.append(messagebox.askyesno('Ранее подписанный PDF',
                            'Создать рядом отдельную копию с плашкой для ранее подписанных PDF в этой пачке? Исходники и прежние подписи не изменятся.',
                            default='no',parent=self.root))
                    finally:ready.set()
        except queue.Empty:pass
        self.root.after(100,self.pump)

    def begin_merge(self, paths, destination, cert_index):
        if self.busy or self.update_gate:
            return
        if cert_index is not None and not 0 <= cert_index < len(self.certs):
            self.merge_tab.status.set('Для подписания выберите действующий сертификат.')
            return
        certificate=self.certs[cert_index] if cert_index is not None else None
        want_stamp=self.stamp.get() if certificate is not None else False
        self.merge_tab.status.set('Подготовка к объединению…')

        def progress(text):
            if self.stop.is_set():
                raise ValueError('Объединение остановлено.')
            self.events.put(('log','merge',text))

        def stamp():
            name=clean_name(certificate['subject'])
            if not name:
                raise ValueError('В выбранном сертификате не указано имя.')
            label=SignerLabel(name,'current',certificate['thumb'],certificate['serial'],
                              certificate['valid_from'],certificate['until'])
            return stamp_pages([label],0,preview=False)

        def work():
            signer=(lambda data:sign_with(certificate['thumb'],data)) if certificate is not None else None
            assemble(paths,destination,signer=signer,stamp=stamp if want_stamp else None,on_status=progress)
            action='PDF подписан' if certificate is not None else 'PDF сохранён'
            self.events.put(('log','merge',f'{action}\n{destination}'))

        self.worker(work,'merge')

    def begin_sign(self):
        if self.busy or self.update_gate:return
        if not self.inp.get() or not self.out.get() or self.combo.current()<0:
            messagebox.showwarning('Не всё выбрано','Выберите обе папки и сертификат.');return
        inp=Path(self.inp.get());out=Path(self.out.get());cert=self.certs[self.combo.current()]
        mode='embedded' if self.mode.get()=='Встроенная в PDF' else 'detached'
        self.status.set('Ищу PDF во вложенных папках…')
        def scan():
            base=out.resolve(strict=True)
            files,hold_name=plan_batch(inp,base)
            if not self.stop.is_set():
                self.events.put(('planned',files,hold_name,base,cert,mode))
        self.worker(scan,'sign')
    def confirm_batch(self,files,hold_name,out,cert,mode):
        if self.busy or self.update_gate:return
        if not files:messagebox.showinfo('Нет PDF','В выбранной папке и её подпапках нет PDF.');return
        files=choose_documents(self.root,files)
        if not files:return
        description='Встроенная в PDF' if mode=='embedded' else 'Отдельный SIG'
        if not messagebox.askokcancel('Подтвердить подписание',f"{len(files)} PDF, включая вложенные папки\nРежим: {description}\nСертификат: {cert['subject']}\nРезультаты: {out}\n\nНачать подписание?"):return
        if self.auto_clear_sign.get():self.clear_log('sign')
        self.status.set('Подписание…')
        want_stamp=self.stamp.get()
        preview_choice=[]
        started_at=datetime.now()
        def work():
            batch_out=create_batch_root(out,started_at)
            self.events.put(('log','sign',f'Папка пакета: {batch_out.name}'))
            held=[]; ok=0; errors=0
            report=(lambda line:self.events.put(('log','sign',line))) if self.diagnostics else None
            for index,item in enumerate(files,1):
                if self.stop.is_set():break
                src=item.source
                label=str(Path(*item.parents,src.name))
                if report:report(f'DIAG file={index}')
                started=perf_counter()
                try:
                    companions=resolve_companions(item,match_companion)
                    output_dir=ensure_branch(batch_out,item.parents)
                    def stamp_for(source_pdf,previous_sidecars):
                        try:
                            already=bool(previous_sidecars or inspection(source_pdf))
                            if already and not preview_choice:
                                ready=threading.Event()
                                self.events.put(('preview_question',preview_choice,ready))
                                while not ready.wait(0.1):
                                    if self.stop.is_set():return None,None
                            if already and not preview_choice[0]:return None,None
                            def describe(data,cms):
                                return provider('describe',data=b64(data),cms=b64(cms))['items']
                            rows,failed=collect_previous(source_pdf,previous_sidecars,describe)
                            current=clean_name(cert['subject'])
                            if not current:raise ValueError('В выбранном сертификате не указано имя.')
                            rows.append(SignerLabel(current,'current',cert['thumb'],cert['serial'],cert['valid_from'],cert['until']))
                            if not already:
                                return stamp_pages(rows,failed,preview=False),None
                            pages=stamp_pages(rows,failed,preview=True)
                            return None,visible_copy(source_pdf,pages)
                        except Exception as ex:
                            self.events.put(('log','sign',label+': плашка не создана: '+str(ex)))
                            return None,None
                    folder=sign_into_folder(src,output_dir,mode,lambda data:sign_with(cert['thumb'],data,report=report),
                                            folder_name=item.folder,companions=companions,
                                            stamp=stamp_for if want_stamp else None,signer_name=cert['subject'])
                    _timing_line(report,'total',started,True)
                    self.events.put(('log','sign',label+' → '+str(folder.relative_to(out))+(f' | прежних подписей: {len(companions)}' if companions else '')));ok+=1
                except SigningRestricted:
                    try:
                        saved=hold_copy(src,batch_out,parents=item.parents,hold_name=hold_name,companions=companions)
                        held.append((saved,output_dir,label))
                        self.events.put(('log','sign',label+' → '+str(saved.relative_to(out))+' (отложен).'))
                    except Exception as ex:
                        errors+=1;self.events.put(('log','sign',label+': '+str(ex)))
                except Exception as ex:
                    errors+=1;self.events.put(('log','sign',label+': '+str(ex)))
            self.events.put(('log','sign',f'Итог: подписано {ok}; отложено {len(held)}; ошибок {errors}.'+(' Остановлено.' if self.stop.is_set() else '')))
            if held:self.events.put(('held',held,out,cert))
        self.worker(work,'sign')

    def offer_replacements(self,held,out,cert):
        if self.busy or self.update_gate:return
        choice=messagebox.askyesno('Требуют решения',
            f'Отложено: {len(held)} PDF. Подписанные оригиналы сохранены.\n\n'
            'Да: создать отдельные копии, удалить из них прежние подписи и поставить только выбранную УКЭП.\n'
            'Нет: оставить как есть.\n\nКопии не являются продолжением существующей цепочки подписей.',default='no')
        if not choice:return
        def work():
            for src,output_dir,label in held:
                if self.stop.is_set():break
                try:
                    folder=sign_replacement(src,output_dir,lambda data:sign_with(cert['thumb'],data))
                    self.events.put(('log','sign',label+' → '+str(folder.relative_to(out))+' (только новая УКЭП).'))
                except Exception as ex:self.events.put(('log','sign',label+': '+str(ex)))
        self.worker(work,'sign')
    def begin_verify(self):
        if self.busy or self.update_gate:return
        if not self.vpdf.get():messagebox.showwarning('Проверка','Выберите PDF.');return
        pdf=Path(self.vpdf.get());sig=self.vsig.get()
        def work():
            data=bounded_read(pdf,LIMIT+2*1024*1024)
            self.events.put(('log','verify',pdf.name))
            if sig:
                if not data.startswith(b'%PDF-'):raise ValueError('Файл не является PDF.')
                result,name=verification(data,normalize_sig(bounded_read(sig,2*1024*1024)))
                self.events.put(('log','verify',result+' | '+name))
                return
            found=inspection(data)
            if not found:self.events.put(('log','verify','Встроенная подпись не найдена.'))
            for i,field in enumerate(found,1):
                if self.stop.is_set():break
                if field.error:
                    self.events.put(('log','verify',f'#{i}: '+field.error));continue
                try:
                    result,name=verification(field.payload,field.cms)
                    coverage='весь текущий PDF' if field.whole else 'только более ранняя редакция'
                    self.events.put(('log','verify',f'#{i}: {result} | {coverage} | {name}'))
                except Exception as ex:self.events.put(('log','verify',f'#{i}: '+str(ex)))
        self.worker(work,'verify')

def main():
    if len(sys.argv)==4 and sys.argv[1]=='--check-update-channel':
        from tempfile import TemporaryDirectory
        target=Path(sys.argv[2])
        try:
            current=sys.argv[3]
            updates.version_key(current)
            with TemporaryDirectory(prefix='pdf-ukep-channel-check-') as folder:
                record=updates.check(current,Path(folder)/'known.json',PUBLIC)
            target.write_text(record.version if record else 'NO_VERIFIED_UPDATE',encoding='utf-8')
        except Exception:
            target.write_text('CHECK_FAILED',encoding='utf-8')
        return
    if len(sys.argv)==3 and sys.argv[1]=='--update-self-check':
        target=Path(sys.argv[2])
        root=tk.Tk()
        try:
            root.withdraw()
            Window(root,update_enabled=False)
            root.update_idletasks()
        finally:
            root.destroy()
        target.write_text(updates.VERSION,encoding='utf-8')
        return
    if len(sys.argv)==3 and sys.argv[1]=='--self-check':
        target=Path(sys.argv[2])
        try:
            import ssl
            tls=ssl.create_default_context()
            if not tls.check_hostname or tls.verify_mode!=ssl.CERT_REQUIRED:
                raise RuntimeError('Self-check: TLS validation is unavailable')
            provider('probe')
            from pdfsign import reader
            sample=stamp_pages([SignerLabel('Иванов Иван Иванович','current')],0,preview=True)
            if 'Иванов Иван Иванович' not in reader(sample).pages[0].extract_text():
                raise RuntimeError('Self-check: missing stamp output')
            root=tk.Tk();root.withdraw();Window(root,update_enabled=False);root.update_idletasks();root.destroy()
            target.write_text('GUI_CADES_OK',encoding='utf-8')
        except Exception as ex: target.write_text('FAILED: '+str(ex),encoding='utf-8')
        return
    if (getattr(sys,'frozen',False) and len(sys.argv)==1
            and updates.run_cached_if_available(Path(sys.executable).resolve(),PUBLIC)):
        return
    root=tk.Tk()
    window=Window(root)
    if getattr(sys,'frozen',False):
        current=Path(sys.executable).resolve()
        cleanup=tuple(sys.argv[2:]) if len(sys.argv)==4 and sys.argv[1]=='--finish-update' else ()
        # 0.12 launches the versioned EXE without a marker if its own
        # release cannot be authenticated for cleanup. Bridge that case.
        bridge=(updates.VERSION=='0.13' and len(sys.argv)==1)
        if current.name==updates.asset_name(updates.VERSION) and (cleanup or sys.argv[1:]==['--after-update'] or bridge):
            def finish_update():
                try:
                    updates.refresh_desktop_shortcut(current)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                    window.events.put(('shortcut_error',))
                    return
                if cleanup:
                    updates.cleanup_after_restart(current,*cleanup,PUBLIC)
            threading.Thread(target=finish_update,daemon=True).start()
    root.mainloop()

if __name__=='__main__':main()
