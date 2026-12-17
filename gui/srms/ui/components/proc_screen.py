"""Generic stored-procedure backed table screen with automatic MLS/Flow protection."""
import tkinter as tk
from tkinter import messagebox, ttk

from srms.core import flow_guard
from srms.core.database import DbError
from srms.ui.components.async_runner import run_async
from srms.ui.components.banner import ClassBanner
from srms.ui.components.data_table import DataTable
from srms.ui.components.dialogs import FormDialog, parse_optional_int, show_error


class ProcScreen(ttk.Frame):
    """Displays rows from a single stored procedure with optional filters and actions."""

    def __init__(
        self,
        parent,
        app,
        title: str,
        proc: str,
        level: int,
        params=None,
        actions=None,
        note: str = None,
        fixed=None,
    ):
        super().__init__(parent, padding=10)
        self.app = app
        self.title = title
        self.proc = proc
        self.level = level
        self.param_spec = params or []
        self.fixed = fixed or {}
        self.actions = actions or []
        self._vars = {}

        ttk.Label(self, text=title, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        self.banner = ClassBanner(self, level)
        self.banner.pack(anchor="w", pady=(2, 6))

        if note:
            ttk.Label(self, text=note, foreground="#555", wraplength=920).pack(anchor="w", pady=(0, 6))

        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 6))
        for name, label, _kind in self.param_spec:
            ttk.Label(bar, text=label + ":").pack(side="left", padx=(0, 4))
            var = tk.StringVar()
            ttk.Entry(bar, textvariable=var, width=14).pack(side="left", padx=(0, 10))
            self._vars[name] = var

        ttk.Button(
            bar,
            text="Refresh" if not self.param_spec else "Load",
            command=self.refresh,
        ).pack(side="left")

        for label, callback in self.actions:
            ttk.Button(bar, text=label, command=lambda cb=callback: cb(self)).pack(side="left", padx=(8, 0))

        self.table = DataTable(self)
        self.table.pack(fill="both", expand=True)
        self.status = ttk.Label(self, text="", foreground="#555", wraplength=920, justify="left")
        self.status.pack(anchor="w", pady=(6, 0))

        if level >= 2:
            flow_guard.protect(self, on_block=self.banner.flash_block)

    def on_show(self) -> None:
        self.refresh()

    def on_hide(self) -> None:
        if self.level >= 2:
            self.table.clear()
            self.status.config(text="")
            flow_guard.clear_clipboard(self.app.root)

    def _collect(self) -> dict:
        out = dict(self.fixed)
        for name, label, kind in self.param_spec:
            raw = self._vars[name].get().strip()
            if raw == "":
                continue
            out[name] = parse_optional_int(raw, label) if kind == "int" else raw
        return out

    def refresh(self) -> None:
        try:
            params = self._collect()
        except ValueError as exc:
            messagebox.showwarning("Check Input", str(exc), parent=self)
            return

        self.status.config(text="Loading…")
        run_async(
            self.app,
            lambda: self.app.db.call(self.proc, params),
            self._loaded,
            self._failed,
            widget=self,
        )

    def _loaded(self, res) -> None:
        self.table.load(res.columns, res.rows)
        count = len(res.rows)
        self.status.config(text=f"{count} record(s)." if count else "No records available.")

    def _failed(self, err: DbError) -> None:
        self.table.clear()
        text = err.message
        low = text.lower()
        if "inference control" in low:
            text += (
                "\n\nResult suppressed to prevent identifying individuals: "
                "aggregate statistics require a minimum group size of 3."
            )
        elif "no read up" in low:
            text += "\n\nBell-LaPadula MLS prevents reading data above your clearance level."
        self.status.config(text="Blocked: " + err.message)
        show_error(self, DbError(text, err.kind))

    def need_row(self):
        row = self.table.selected()
        if row is None:
            messagebox.showinfo("Select a Record", "Please select a row in the table first.", parent=self)
        return row

    def call_then_refresh(self, proc: str, params: dict, ok_msg: str) -> None:
        def done(_res):
            messagebox.showinfo("Success", ok_msg, parent=self)
            self.refresh()

        run_async(self.app, lambda: self.app.db.call(proc, params), done, widget=self)

    def ask(self, title: str, fields):
        return FormDialog.ask(self, title, fields, protect_it=self.level >= 2)
