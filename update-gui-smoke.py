"""Exercise the actual Tk startup/update gate without networking or using a signing key."""
from pathlib import Path
import time
from tkinter import Tk, ttk
from unittest.mock import patch
from app import Window
import updates

def widgets(w):
    for child in w.winfo_children():
        yield child
        yield from widgets(child)

root = Tk()
root.tk.call("tk", "scaling", 2.0)
record = updates.Manifest("0.8", 1, "0"*64)
try:
    with patch("app.updates.check", return_value=record) as check, patch.object(Window, "refresh") as refresh:
        w = Window(root, update_enabled=True)
        root.geometry("700x470+20000+20000")
        assert w.start.instate(["disabled"]) and w.verify_button.instate(["disabled"])
        end = time.monotonic() + 3
        while w.pending_update is None and time.monotonic() < end:
            root.update()
            time.sleep(0.02)
        assert w.pending_update == record and check.call_count == 1
        assert w.start.instate(["disabled"]) and w.verify_button.instate(["disabled"])
        assert not refresh.called
        assert w.update_button.winfo_ismapped()
        book = next(x for x in widgets(root) if isinstance(x, ttk.Notebook))
        assert [book.tab(tab, "text") for tab in book.tabs()] == ["Подписание", "Объединение", "Проверка", "Обновления", "О программе"]
        assert root.winfo_children() == [book], "Update footer must not occupy the main window"
        assert book.select() == str(w.update_tab), "Mandatory update must open its tab"
        assert w.update_button in list(widgets(w.update_tab))
        assert w.merge_tab.add_button.instate(["disabled"])
        for index in (0, 2):
            book.select(index)
            root.update()
            clear = next(x for x in widgets(root.nametowidget(book.select()))
                         if isinstance(x, ttk.Button) and x.cget("text") == "Очистить лог")
            assert clear.winfo_ismapped() and clear.winfo_height() >= clear.winfo_reqheight()
        book.select(w.update_tab)
        root.update()
        # User click retries after a failure without making old signing buttons available.
        with patch("app.updates.stage", side_effect=ValueError("Rejected")), patch("app.messagebox.showerror") as error:
            w.update_button.invoke()
            end = time.monotonic() + 3
            while not error.called and time.monotonic() < end:
                root.update()
                time.sleep(0.02)
            assert error.called and not w.update_running
            assert w.start.instate(["disabled"]) and w.verify_button.instate(["disabled"])
        w.show_update_result(None)
        assert w.update_gate
        w.pending_update = None
        w.show_update_result(None)
        root.update()
        assert w.start.instate(["!disabled"]) and w.verify_button.instate(["!disabled"])
        assert refresh.called
    print("UPDATE_GUI_GATE_AND_FOOTERS_OK")
finally:
    root.destroy()
