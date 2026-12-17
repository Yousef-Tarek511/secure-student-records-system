"""Security Lab screen — live demonstration of MLS (NRU / NWD) & Flow Control."""
import tkinter as tk
from tkinter import ttk

from srms.core import flow_guard
from srms.ui.components.async_runner import run_async
from srms.ui.components.banner import ClassBanner
from srms.ui.components.data_table import DataTable
from srms.ui.components.dialogs import show_error

CLASSIFIED_TABLES = [
    "COURSE",
    "STUDENT",
    "INSTRUCTOR",
    "ATTENDANCE",
    "STUDENT_COURSE",
    "COURSE_TA",
    "COURSE_INSTRUCTOR",
    "GRADES",
    "USERS",
    "ROLE_REQUESTS",
    "SECURITY_AUDIT_LOG",
]


class SecurityLab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=10)
        self.app = app
        self.level = max(2, app.session.clearance)

        ttk.Label(self, text="Security Lab — MLS & Flow Control", font=("Segoe UI", 14, "bold")).pack(anchor="w")

        # Show the user's true session clearance (never falsely claim TOP SECRET for Student/TA)
        self.banner = ClassBanner(self, app.session.clearance, prefix="YOUR CLEARANCE")
        self.banner.pack(anchor="w", pady=(2, 6))

        ttk.Label(
            self,
            wraplength=920,
            foreground="#555",
            text=(
                "Every button invokes a SQL Server stored procedure; all decisions are enforced by the database. "
                "Classification Levels: 0 = Public, 1 = Confidential, 2 = Secret, 3 = Top Secret."
            ),
        ).pack(anchor="w")

        # 1. Bell-LaPadula No Read Up
        nru_box = ttk.LabelFrame(self, text="Bell-LaPadula: No Read Up (NRU)", padding=8)
        nru_box.pack(fill="x", pady=6)
        self.lvl_var = tk.StringVar(value="0")
        ttk.Label(nru_box, text="Target Classification Level:").pack(side="left")
        ttk.Combobox(
            nru_box, textvariable=self.lvl_var, values=["0", "1", "2", "3"], state="readonly", width=5
        ).pack(side="left", padx=6)
        ttk.Button(nru_box, text="Attempt Read", command=self.read_level).pack(side="left")

        # 2. Bell-LaPadula No Write Down & Flow Control
        flow_box = ttk.LabelFrame(self, text="Bell-LaPadula: No Write Down (NWD) & Flow Control", padding=8)
        flow_box.pack(fill="x")

        self.tgt_var = tk.StringVar(value=CLASSIFIED_TABLES[0])
        self.src_var = tk.StringVar(value="GRADES")

        ttk.Label(flow_box, text="Target Table:").grid(row=0, column=0, sticky="w")
        ttk.Combobox(
            flow_box, textvariable=self.tgt_var, values=CLASSIFIED_TABLES, state="readonly", width=22
        ).grid(row=0, column=1, padx=6)
        ttk.Button(flow_box, text="Attempt Write (No Write Down)", command=self.test_nwd).grid(row=0, column=2)

        ttk.Label(flow_box, text="Source Table:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Combobox(
            flow_box, textvariable=self.src_var, values=CLASSIFIED_TABLES, state="readonly", width=22
        ).grid(row=1, column=1, padx=6)
        ttk.Button(flow_box, text="Verify Data Flow (Source → Target)", command=self.test_flow).grid(row=1, column=2)
        ttk.Button(flow_box, text="Attempt Transfer (Source → Target)", command=self.test_transfer).grid(
            row=1, column=3, padx=6
        )

        self.result_lbl = ttk.Label(self, text="", wraplength=920, justify="left", font=("Segoe UI", 10, "bold"))
        self.result_lbl.pack(anchor="w", pady=8)

        self.table = DataTable(self)
        self.table.pack(fill="both", expand=True)

        # Protect the output table from copy/export whenever classified results are displayed
        flow_guard.protect(self.table, on_block=self.banner.flash_block)

    def on_show(self) -> None:
        pass

    def on_hide(self) -> None:
        self.table.clear()
        self.result_lbl.config(text="")
        flow_guard.clear_clipboard(self.app.root)

    def _run(self, proc: str, params: dict, allowed_text: str, show_count: bool = False) -> None:
        self.result_lbl.config(text="Evaluating policy in SQL Server…", foreground="#555")
        self.table.clear()

        def on_ok(res):
            if res.rows:
                self.table.load(res.columns, res.rows)
            suffix = f" ({len(res.rows)} row(s) returned)" if show_count else ""
            self.result_lbl.config(text="ALLOWED BY DATABASE: " + allowed_text + suffix, foreground="#1b7f3b")

        def on_err(err):
            self.result_lbl.config(text="BLOCKED BY DATABASE: " + err.message, foreground="#b3261e")
            show_error(self, err)

        run_async(self.app, lambda: self.app.db.call(proc, params), on_ok, on_err, widget=self)

    def read_level(self) -> None:
        lvl = int(self.lvl_var.get())
        self._run(
            "usp_MLS_ReadByClassification",
            {"TargetLevel": lvl},
            f"Clearance covers classification level {lvl}.",
            show_count=True,
        )

    def test_nwd(self) -> None:
        target = self.tgt_var.get()
        self._run("usp_EnforceNoWriteDown", {"Target_Table": target}, f"Write to {target} is permitted.")

    def test_flow(self) -> None:
        src, tgt = self.src_var.get(), self.tgt_var.get()
        self._run("usp_PreventDownflow", {"Source_Table": src, "Target_Table": tgt}, f"Flow {src} → {tgt} is permitted.")

    def test_transfer(self) -> None:
        src, tgt = self.src_var.get(), self.tgt_var.get()
        self._run(
            "usp_TransferClassifiedData",
            {"Source_Table": src, "Target_Table": tgt, "Record_Summary": "GUI security lab verified transfer"},
            f"Transfer {src} → {tgt} completed safely.",
        )
