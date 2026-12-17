"""Reusable modal form dialog and sanitized error dialogs."""
import tkinter as tk
from tkinter import messagebox, ttk

from srms.core import flow_guard
from srms.core.database import DbError


def show_error(parent, err, title: str = "Request Denied") -> None:
    msg = err.message if isinstance(err, DbError) else "Something went wrong."
    if isinstance(err, DbError) and err.kind == "rule":
        title = "Security Policy Enforced by Database"
    messagebox.showwarning(title, msg, parent=parent)


def parse_optional_int(text: str, label: str):
    text = text.strip()
    if not text:
        return None
    if not text.lstrip("-").isdigit():
        raise ValueError(f"{label} must be a whole number.")
    return int(text)


class FormDialog(tk.Toplevel):
    """Modal input dialog supporting text, password, combo, check, multiline, and readonly fields."""

    def __init__(self, parent, title: str, fields, protect_it: bool = False):
        super().__init__(parent)
        self.title(title)
        self.transient(parent.winfo_toplevel())
        self.resizable(False, False)
        self.result = None
        self._vars = {}

        body = ttk.Frame(self, padding=16)
        body.pack(fill="both", expand=True)

        for row_idx, (key, label, kind, extra) in enumerate(fields):
            ttk.Label(body, text=label).grid(row=row_idx, column=0, sticky="w", pady=4, padx=(0, 10))
            if kind == "check":
                var = tk.BooleanVar(value=bool(extra))
                ttk.Checkbutton(body, variable=var).grid(row=row_idx, column=1, sticky="w")
            elif kind == "combo":
                var = tk.StringVar(value=extra[0] if extra else "")
                ttk.Combobox(body, textvariable=var, values=extra, state="readonly", width=32).grid(
                    row=row_idx, column=1, sticky="ew"
                )
            elif kind == "multiline":
                txt = tk.Text(body, width=34, height=4, wrap="word")
                txt.grid(row=row_idx, column=1, sticky="ew")
                self._vars[key] = (kind, txt)
                continue
            else:
                var = tk.StringVar(value="" if extra is None else str(extra))
                entry = ttk.Entry(
                    body,
                    textvariable=var,
                    width=35,
                    show="•" if kind == "password" else "",
                    state="readonly" if kind == "readonly" else "normal",
                )
                entry.grid(row=row_idx, column=1, sticky="ew")
            self._vars[key] = (kind, var)

        btns = ttk.Frame(body)
        btns.grid(row=len(fields), column=0, columnspan=2, pady=(12, 0), sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="OK", command=self._ok).pack(side="right")

        if protect_it:
            flow_guard.protect(self)

        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.wait_visibility()
        self.focus_set()

    def _ok(self) -> None:
        out = {}
        for key, (kind, var) in self._vars.items():
            out[key] = var.get("1.0", "end").strip() if kind == "multiline" else var.get()
        self.result = out
        self.destroy()

    @classmethod
    def ask(cls, parent, title: str, fields, protect_it: bool = False):
        dlg = cls(parent, title, fields, protect_it)
        parent.wait_window(dlg)
        return dlg.result
