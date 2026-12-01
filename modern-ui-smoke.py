from tkinter import Tk, ttk
from unittest.mock import patch
from app import Window
from ui_theme import SURFACE, ACCENT

root=Tk()
root.geometry("700x470+20000+20000")
try:
    with patch.object(Window, "check_updates"):
        w=Window(root, update_enabled=True)
        root.geometry("700x470+20000+20000")
        root.update()
        assert w.start.cget("style") == "Primary.TButton"
        assert w.verify_button.cget("style") == "Primary.TButton"
        assert w.update_button.cget("style") == "Primary.TButton"
        assert ttk.Style(root).lookup("Primary.TButton","background") == ACCENT
        assert w.loggers["sign"].cget("background") != SURFACE
        assert root.winfo_children() == [w.book]
        assert [w.book.tab(x,"text") for x in w.book.tabs()] == ["Подписание","Проверка","Обновления"]
        assert w.auto_clear_sign.get()
    print("MODERN_THEME_WIRED_TO_REAL_WIDGETS")
finally:
    root.destroy()
