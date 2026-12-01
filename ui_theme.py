"""Compact Windows desktop styling shared by the workspace and dialogs."""
from tkinter import PhotoImage, ttk

CANVAS = "#F1F5F5"
SURFACE = "#FFFFFF"
PANEL = "#F5F8F8"
INK = "#102A2C"
MUTED = "#4D6666"
EDGE = "#CEDADB"
ACCENT = "#076B5B"
HOVER = "#075749"
FOCUS = "#237AC5"
TINT = "#E3F1ED"
DISABLED = "#E6ECEC"
FONT = "Segoe UI"


def configure(root):
    root.configure(background=CANVAS)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure(".", font=(FONT, 9), foreground=INK, background=SURFACE,
                    bordercolor=EDGE, lightcolor=SURFACE, darkcolor=SURFACE,
                    focuscolor=FOCUS, selectbackground=TINT, selectforeground=INK)
    style.configure("TNotebook", background=CANVAS, bordercolor=EDGE,
                    borderwidth=1, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", padding=(15, 6), font=(FONT, 9, "bold"))
    style.map("TNotebook.Tab", background=[("selected", SURFACE), ("active", TINT), ("!selected", CANVAS)],
              foreground=[("selected", ACCENT), ("!selected", MUTED)],
              bordercolor=[("focus", FOCUS), ("selected", EDGE)],
              expand=[("selected", (0, 0, 0, 0)), ("!selected", (0, 0, 0, 0))])
    style.configure("TButton", padding=(10, 3), background=PANEL,
                    borderwidth=1, bordercolor=EDGE, lightcolor=PANEL, darkcolor=PANEL)
    style.map("TButton", background=[("disabled", DISABLED), ("pressed", EDGE), ("active", TINT)],
              foreground=[("disabled", MUTED)], bordercolor=[("focus", FOCUS)])
    style.configure("Primary.TButton", padding=(13, 4), background=ACCENT,
                    bordercolor=ACCENT, lightcolor=ACCENT, darkcolor=ACCENT,
                    foreground=SURFACE, font=(FONT, 9, "bold"))
    style.map("Primary.TButton", background=[("disabled", DISABLED), ("pressed", HOVER), ("active", HOVER)],
              foreground=[("disabled", MUTED), ("!disabled", SURFACE)],
              bordercolor=[("focus", FOCUS), ("disabled", EDGE), ("!disabled", ACCENT)])
    for name in ("TEntry", "TCombobox"):
        style.configure(name, padding=(7, 3), fieldbackground=PANEL, bordercolor=EDGE,
                        lightcolor=PANEL, darkcolor=PANEL, arrowsize=13)
        style.map(name, fieldbackground=[("readonly", PANEL)], bordercolor=[("focus", FOCUS)],
                  selectforeground=[("readonly", INK)], selectbackground=[("readonly", TINT)])
    style.configure("TCheckbutton", padding=(1, 2))
    if not hasattr(root, "_pdf_check_images"):
        checkboxes(root, style)
    style.configure("Title.TLabel", font=(FONT, 16, "bold"), foreground=INK)
    style.configure("Muted.TLabel", foreground=MUTED)
    style.configure("Section.TLabel", font=(FONT, 9, "bold"), foreground=MUTED)
    style.configure("Badge.TLabel", background=TINT, foreground=ACCENT,
                    padding=(8, 3), font=(FONT, 9, "bold"))
    style.configure("Status.TLabel", background=PANEL, foreground=INK, padding=(9, 6))
    style.configure("Vertical.TScrollbar", background=CANVAS, troughcolor=PANEL,
                    arrowcolor=MUTED, bordercolor=PANEL, arrowsize=12)
    return style


def heading(parent, title, badge):
    row = ttk.Frame(parent)
    row.pack(fill="x", pady=(0, 6))
    ttk.Label(row, text=title, style="Title.TLabel").pack(side="left")
    ttk.Label(row, text=badge, style="Badge.TLabel").pack(side="right")

def checkboxes(root, style):
    def mark(chosen, disabled=False):
        im = PhotoImage(master=root, width=16, height=16)
        im.put(EDGE if not chosen or disabled else ACCENT, to=(0, 0, 16, 16))
        im.put(DISABLED if disabled else ACCENT if chosen else SURFACE, to=(1, 1, 15, 15))
        if chosen:
            for x, y in ((3,7), (4,8), (5,9), (6,10), (7,9), (8,8), (9,7), (10,6), (11,5)):
                im.put(MUTED if disabled else SURFACE, to=(x, y, x+2, y+2))
        return im

    empty, checked, off, off_checked = (mark(False), mark(True), mark(False, True), mark(True, True))
    root._pdf_check_images = (empty, checked, off, off_checked)
    style.element_create("PdfCheck.indicator", "image", empty,
                         ("disabled selected", off_checked), ("disabled", off),
                         ("selected", checked), padding=(0, 0, 6, 0), sticky="w")
    style.layout("TCheckbutton", [("Checkbutton.padding", {"sticky":"nswe", "children":[
        ("PdfCheck.indicator", {"side":"left", "sticky":""}),
        ("Checkbutton.focus", {"side":"left", "sticky":"w", "children":[
            ("Checkbutton.label", {"sticky":"nswe"})]})]})])
