from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk

from merge_pdf import SUPPORTED_TYPES


class MergeTab(ttk.Frame):
    def __init__(self, parent, certificate, stamp, refresh, start):
        super().__init__(parent, padding=(12, 8))
        self.start_merge = start
        self.sources = {}
        self.next_id = 0
        self.blocked = False

        toolbar = ttk.Frame(self)
        toolbar.pack(fill='x', pady=(0, 6))
        self.add_button = ttk.Button(toolbar, text='Добавить файлы…', command=self.add)
        self.add_button.pack(side='left')
        self.remove_button = ttk.Button(toolbar, text='Убрать', command=self.remove)
        self.down_button = ttk.Button(toolbar, text='↓ Ниже', command=lambda: self.move(1))
        self.up_button = ttk.Button(toolbar, text='↑ Выше', command=lambda: self.move(-1))
        for button in (self.remove_button, self.down_button, self.up_button):
            button.pack(side='right', padx=(6, 0))

        table = ttk.Frame(self)
        table.pack(fill='both', expand=True)
        self.files = ttk.Treeview(table, columns=('name', 'directory'), show='headings', height=5)
        self.files.heading('name', text='Файл')
        self.files.heading('directory', text='Папка')
        self.files.column('name', width=285, minwidth=150)
        self.files.column('directory', width=375, minwidth=130)
        scroll = ttk.Scrollbar(table, orient='vertical', command=self.files.yview)
        self.files.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        self.files.pack(side='left', fill='both', expand=True)
        self.files.bind('<<TreeviewSelect>>', lambda event: self.sync(self.blocked))
        self.files.bind('<Delete>', lambda event: self.remove())
        self.files.bind('<Alt-Up>', lambda event: self.move(-1))
        self.files.bind('<Alt-Down>', lambda event: self.move(1))

        signer = ttk.Frame(self)
        signer.pack(fill='x', pady=(8, 3))
        ttk.Label(signer, text='Сертификат').pack(side='left', padx=(0, 10))
        self.combo = ttk.Combobox(signer, textvariable=certificate, state='readonly')
        self.combo.pack(side='left', fill='x', expand=True)
        self.refresh_button = ttk.Button(signer, text='Обновить', command=refresh)
        self.refresh_button.pack(side='left', padx=(8, 0))

        actions = ttk.Frame(self)
        actions.pack(fill='x', pady=(3, 6))
        self.stamp_button = ttk.Checkbutton(actions, text='Плашка с подписантом', variable=stamp)
        self.stamp_button.pack(side='left')
        self.sign_button = ttk.Button(actions, text='Объединить и подписать',
                                      command=lambda: self.output(True), style='Primary.TButton')
        self.sign_button.pack(side='right')
        self.merge_button = ttk.Button(actions, text='Объединить', command=lambda: self.output(False))
        self.merge_button.pack(side='right', padx=(0, 6))
        self.status = tk.StringVar(value='Добавьте PDF, документы, изображения или TXT в нужном порядке.')
        ttk.Label(self, textvariable=self.status, style='Status.TLabel', wraplength=620).pack(fill='x')

    def add(self):
        if self.blocked:
            return
        patterns = ' '.join('*' + extension for extension in sorted(SUPPORTED_TYPES))
        filenames = filedialog.askopenfilenames(parent=self, title='Файлы для объединения',
                                                filetypes=[('Поддерживаемые файлы', patterns)])
        for name in filenames:
            path = Path(name)
            self.next_id += 1
            key = str(self.next_id)
            self.files.insert('', 'end', iid=key, values=(path.name, str(path.parent)))
            self.sources[key] = path
        if filenames:
            self.show_count()

    def move(self, step):
        if self.blocked:
            return
        items = self.files.get_children()
        selected = set(self.files.selection())
        for key in sorted(selected, key=self.files.index, reverse=step > 0):
            target = self.files.index(key) + step
            current = self.files.get_children()
            if 0 <= target < len(items) and current[target] not in selected:
                self.files.move(key, '', target)
        if selected:
            self.files.see(next(iter(selected)))
        self.sync(self.blocked)

    def remove(self):
        if self.blocked:
            return
        for key in self.files.selection():
            del self.sources[key]
            self.files.delete(key)
        self.show_count()

    def show_count(self):
        self.status.set(f'Файлов в списке — {len(self.sources)}. Порядок строк задаёт порядок страниц.'
                        if self.sources else 'Добавьте PDF, документы, изображения или TXT в нужном порядке.')
        self.sync(self.blocked)

    def output(self, sign):
        if self.blocked or not self.sources:
            return
        index = self.combo.current()
        if sign and index < 0:
            self.status.set('Выберите сертификат. Нажмите «Обновить», чтобы перечитать хранилище.')
            self.combo.focus_set()
            return
        paths = [self.sources[key] for key in self.files.get_children()]
        filename = filedialog.asksaveasfilename(
            parent=self, title='Сохранить PDF', initialdir=str(paths[0].parent),
            initialfile='Объединённый подписанный.pdf' if sign else 'Объединённый.pdf',
            defaultextension='.pdf', filetypes=[('PDF', '*.pdf')], confirmoverwrite=False,
        )
        if filename:
            self.start_merge(paths, Path(filename), index if sign else None)

    def sync(self, blocked):
        self.blocked = blocked
        order = self.files.get_children()
        selected = set(self.files.selection())
        self.files.state(['disabled' if blocked else '!disabled'])
        self.combo.configure(state='disabled' if blocked else 'readonly')
        up = any(key in selected and index > 0 and order[index - 1] not in selected
                 for index, key in enumerate(order))
        down = any(key in selected and index + 1 < len(order) and order[index + 1] not in selected
                   for index, key in enumerate(order))
        for control, ready in ((self.add_button, True), (self.refresh_button, True), (self.stamp_button, True),
                               (self.sign_button, order), (self.merge_button, order), (self.remove_button, selected),
                               (self.up_button, up), (self.down_button, down)):
            control.configure(state='normal' if ready and not blocked else 'disabled')
