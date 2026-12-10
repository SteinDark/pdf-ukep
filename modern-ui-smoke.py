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
        assert [w.book.tab(x,"text") for x in w.book.tabs()] == ["Подписание","Объединение","Проверка","Обновления","О программе"]
        assert w.auto_clear_sign.get()
        w.book.select(w.about_tab)
        root.update()
        tab=w.about_tab
        labels=[str(c.cget("text")) for c in tab.winfo_children() if isinstance(c,ttk.Label)]
        assert any("SteinDark" in t for t in labels)
        from updates import VERSION
        assert any(VERSION in t for t in labels)
        link=next(c for c in tab.winfo_children() if isinstance(c,ttk.Button))
        assert link.winfo_ismapped()
        with patch("app.webbrowser.open",return_value=True) as open_link:
            link.invoke()
            open_link.assert_called_once_with("https://github.com/SteinDark/pdf-ukep")
    print("MODERN_THEME_WIRED_TO_REAL_WIDGETS")
finally:
    root.destroy()
