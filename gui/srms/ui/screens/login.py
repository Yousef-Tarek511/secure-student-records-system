"""Login screen (Requirement 5.1: username/password auth, role+clearance detection, SHA-256 hashing)."""
import tkinter as tk
from tkinter import ttk

from srms.core.database import Database, DbError
from srms.core.session import Session
from srms.ui.components.async_runner import run_async


class LoginScreen(ttk.Frame):
    def __init__(self, parent, app, message: str = None):
        super().__init__(parent)
        self.app = app

        outer = ttk.Frame(self)
        outer.place(relx=0.5, rely=0.45, anchor="center")

        ttk.Label(outer, text="Secure Student Records Management System", font=("Segoe UI", 17, "bold")).pack()
        ttk.Label(outer, text="Role-Based & Multilevel Security Portal", foreground="#555").pack(pady=(2, 16))

        box = ttk.LabelFrame(outer, text="Sign In", padding=18)
        box.pack()

        self.u_var = tk.StringVar()
        self.p_var = tk.StringVar()

        ttk.Label(box, text="Username").grid(row=0, column=0, sticky="w", pady=4, padx=(0, 10))
        ue = ttk.Entry(box, textvariable=self.u_var, width=30)
        ue.grid(row=0, column=1, pady=4)

        ttk.Label(box, text="Password").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 10))
        pe = ttk.Entry(box, textvariable=self.p_var, width=30, show="•")
        pe.grid(row=1, column=1, pady=4)

        self.login_btn = ttk.Button(box, text="Log In", command=self._submit)
        self.login_btn.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(12, 0))

        self.msg_lbl = ttk.Label(outer, text=message or "", foreground="#b3261e", wraplength=520)
        self.msg_lbl.pack(pady=10)

        ttk.Label(
            outer,
            text="Guests may sign in using the guest account to browse public course information.",
            foreground="#666",
            wraplength=420,
        ).pack()

        ue.focus_set()
        for entry in (ue, pe):
            entry.bind("<Return>", lambda _e: self._submit())

    def _submit(self) -> None:
        user = self.u_var.get().strip()
        pwd = self.p_var.get()
        if not user or not pwd:
            self.msg_lbl.config(text="Please enter both username and password.", foreground="#b3261e")
            return

        self.login_btn.state(["disabled"])
        self.msg_lbl.config(text="Authenticating…", foreground="#555")

        cfg = self.app.cfg
        db = Database(cfg["connection_string"], cfg["impersonate"], cfg["timeout"])

        def work():
            db.connect_as(user)
            return db.login(user, pwd)

        def on_ok(res):
            self.p_var.set("")
            rows = res.dicts()
            if not rows:
                db.shutdown()
                self._fail(DbError("Invalid username or password.", "auth"))
                return
            row = rows[0]
            self.app.on_authenticated(
                db,
                Session(
                    user_id=int(row["User_ID"]),
                    username=str(row["Username"]),
                    role=str(row["User_Role"]),
                    clearance=int(row["Clearance_Level"]),
                ),
            )

        def on_err(err):
            db.shutdown()
            self._fail(err)

        run_async(self.app, work, on_ok, on_err, widget=self, db=db)

    def _fail(self, err: DbError) -> None:
        self.p_var.set("")
        self.login_btn.state(["!disabled"])
        text = (
            err.message
            if err.kind in ("auth", "connection")
            else "Login failed. Please check your credentials and try again."
        )
        if self.app.cfg.get("debug") and getattr(err, "detail", ""):
            text += "\n\n[technical] " + err.detail
        self.msg_lbl.config(text=text, foreground="#b3261e")
