"""Worker-thread async helper so Tkinter never freezes during DB calls."""
import tkinter as tk

from srms.core.database import DbError
from srms.ui.components.dialogs import show_error


def run_async(app, fn, on_ok, on_err=None, widget=None, db=None) -> None:
    fut = (db or app.db).submit(fn)

    def poll():
        if not fut.done():
            app.root.after(40, poll)
            return
        try:
            res = fut.result()
        except DbError as exc:
            if exc.kind == "connection":
                app.connection_lost(exc)
                return
            (on_err or (lambda err: show_error(widget or app.root, err)))(exc)
            return
        except Exception:
            fallback = DbError("An unexpected error occurred.")
            (on_err or (lambda err: show_error(widget or app.root, err)))(fallback)
            return

        if widget is not None:
            try:
                if not widget.winfo_exists():
                    return
            except tk.TclError:
                return
        on_ok(res)

    poll()
