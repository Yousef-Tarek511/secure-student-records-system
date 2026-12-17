"""GUI Flow Control guardrails (Bonus: Block Copy/Paste & Export on Secret/Top Secret panels)."""
import sys

_CLIPBOARD_AND_EXPORT_SEQS = (
    "<Control-c>", "<Control-C>",
    "<Control-x>", "<Control-X>",
    "<Control-v>", "<Control-V>",
    "<Control-Insert>", "<Shift-Insert>", "<Shift-Delete>",
    "<Control-a>", "<Control-A>",
    "<<Copy>>", "<<Cut>>", "<<Paste>>", "<<PasteSelection>>", "<<SelectAll>>",
    "<Button-2>", "<Button-3>", "<ButtonRelease-2>", "<ButtonRelease-3>",
    "<Control-s>", "<Control-S>", "<Control-p>", "<Control-P>",
)

_DATA_VIEW_DRAG_SEQS = (
    "<Control-Button-1>", "<Shift-Button-1>",
    "<B1-Motion>", "<Double-Button-1>", "<Triple-Button-1>",
    "<Shift-Key-Left>", "<Shift-Key-Right>",
)

_INPUT_CLASSES = ("Entry", "TEntry", "Text", "TCombobox", "Spinbox", "TSpinbox")


def protect(widget, on_block=None) -> None:
    """Recursively block copy/cut/paste/export/print shortcuts on classified widgets.

    If `on_block` is provided, it is called whenever a blocked shortcut is attempted so
    the panel can display clear visual feedback during security demonstrations.
    """

    def _handle(event):
        if on_block is not None:
            keysym = getattr(event, "keysym", "") or ""
            num = getattr(event, "num", None)
            if keysym.lower() in ("s", "p"):
                on_block("Export / print is blocked on Secret & Top Secret panels.")
            elif num in (2, 3):
                on_block("Context menu copy/export is blocked on Secret & Top Secret panels.")
            else:
                on_block("Copy / cut / paste is blocked on Secret & Top Secret panels.")
        return "break"

    def _silent_stop(_event):
        return "break"

    try:
        cls = widget.winfo_class()
        for seq in _CLIPBOARD_AND_EXPORT_SEQS:
            widget.bind(seq, _handle)

        if cls not in _INPUT_CLASSES:
            for seq in _DATA_VIEW_DRAG_SEQS:
                widget.bind(seq, _silent_stop)

        if cls in ("Entry", "Text", "Spinbox"):
            widget.configure(exportselection=False)
    except Exception:
        pass

    for child in widget.winfo_children():
        protect(child, on_block=on_block)


def clear_clipboard(root) -> None:
    try:
        root.clipboard_clear()
        root.clipboard_append("")
        root.update_idletasks()
    except Exception:
        pass


def set_capture_exclusion(window, enabled: bool) -> bool:
    """Optional Windows screen-capture exclusion (WDA_EXCLUDEFROMCAPTURE = 0x11)."""
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes

        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        return bool(ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, 0x11 if enabled else 0x0))
    except Exception:
        return False
