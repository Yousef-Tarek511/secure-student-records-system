"""Part B — Role Upgrade Request screens (Student/TA submission & Admin pending queue)."""
import tkinter as tk
from tkinter import messagebox, ttk

from srms.ui.components.async_runner import run_async
from srms.ui.components.banner import ClassBanner
from srms.ui.components.data_table import DataTable
from srms.ui.components.proc_screen import ProcScreen


def admin_requests_screen(app, parent):
    def review(decision: str):
        def _execute(scr: ProcScreen):
            row = scr.need_row()
            if row is None:
                return
            if messagebox.askyesno(
                "Confirm Decision",
                f"{decision} role upgrade request for '{row['Username']}' "
                f"({row['Current_Role']} → {row['Requested_Role']})?",
                parent=scr,
            ):
                ok_msg = "Request approved and user role updated." if decision == "Approve" else "Request denied; user role unchanged."
                scr.call_then_refresh(
                    "usp_Admin_ReviewRoleRequest",
                    {"Request_ID": row["Request_ID"], "Decision": decision},
                    ok_msg,
                )

        return _execute

    return ProcScreen(
        parent,
        app,
        title="Pending Role Requests",
        proc="usp_Admin_GetPendingRoleRequests",
        level=3,
        actions=[("Approve", review("Approve")), ("Deny", review("Deny"))],
        note="Top Secret governance queue. Approving updates the user's role & SQL membership; Denying leaves the role unchanged.",
    )


class RoleRequestScreen(ttk.Frame):
    """Part B submission form for Student (→ TA / Instructor) and TA (→ Instructor)."""

    UPGRADES = {
        "Student": ["TA", "Instructor"],
        "TA": ["Instructor"],
    }

    def __init__(self, parent, app):
        super().__init__(parent, padding=10)
        self.app = app
        self.level = 1  # Own request view matches Student/TA Confidential clearance

        ttk.Label(self, text="Request Role Upgrade", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ClassBanner(self, 1).pack(anchor="w", pady=(2, 6))
        ttk.Label(
            self,
            text="Submit a privilege-escalation request for Admin review. Roles never change automatically.",
            foreground="#555",
            wraplength=920,
        ).pack(anchor="w", pady=(0, 8))

        opts = self.UPGRADES.get(app.session.role, [])
        form = ttk.LabelFrame(self, text="New Role Upgrade Request", padding=12)
        form.pack(fill="x")

        self.role_var = tk.StringVar(value=opts[0] if opts else "")
        ttk.Label(form, text="Requested Role").grid(row=0, column=0, sticky="w", pady=4, padx=(0, 10))
        ttk.Combobox(
            form, textvariable=self.role_var, values=opts, state="readonly", width=28
        ).grid(row=0, column=1, sticky="w")

        ttk.Label(form, text="Reason / Justification (required)").grid(row=1, column=0, sticky="nw", pady=4, padx=(0, 10))
        self.reason = tk.Text(form, width=62, height=3, wrap="word")
        self.reason.grid(row=1, column=1, sticky="w", pady=4)

        ttk.Label(form, text="Optional Comments").grid(row=2, column=0, sticky="nw", pady=4, padx=(0, 10))
        self.comments = tk.Text(form, width=62, height=2, wrap="word")
        self.comments.grid(row=2, column=1, sticky="w", pady=4)

        self.submit_btn = ttk.Button(form, text="Submit Request", command=self.submit)
        self.submit_btn.grid(row=3, column=1, sticky="w", pady=(8, 0))

        ttk.Label(self, text="My Submitted Requests", font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(14, 4))
        self.table = DataTable(self)
        self.table.pack(fill="both", expand=True)
        self.status = ttk.Label(self, text="", foreground="#555")
        self.status.pack(anchor="w", pady=(4, 0))

    def on_show(self) -> None:
        run_async(
            self.app,
            lambda: self.app.db.call("usp_GetMyRoleRequests"),
            lambda r: (
                self.table.load(r.columns, r.rows),
                self.status.config(text=f"{len(r.rows)} request(s)."),
            ),
            widget=self,
        )

    def on_hide(self) -> None:
        self.table.clear()
        self.reason.delete("1.0", "end")
        self.comments.delete("1.0", "end")

    def submit(self) -> None:
        reason = self.reason.get("1.0", "end").strip()
        comments = self.comments.get("1.0", "end").strip()
        if not self.role_var.get():
            return
        if len(reason) < 5:
            messagebox.showwarning(
                "Check Input",
                "Please provide a clear reason/justification (at least 5 characters).",
                parent=self,
            )
            return

        params = {"Requested_Role": self.role_var.get(), "Reason": reason}
        if comments:
            params["Comments"] = comments

        def on_ok(_res):
            messagebox.showinfo(
                "Request Submitted",
                "Your role upgrade request has been saved with status 'Pending'.\n"
                "Your role will only change if an Admin approves it.",
                parent=self,
            )
            self.reason.delete("1.0", "end")
            self.comments.delete("1.0", "end")
            self.on_show()

        run_async(self.app, lambda: self.app.db.call("usp_SubmitRoleRequest", params), on_ok, widget=self)
