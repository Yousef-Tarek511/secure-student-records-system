"""Main Tkinter application shell: lifecycle, header bar, tab switching, and secure logout."""
import tkinter as tk
from tkinter import ttk

from srms.core import flow_guard
from srms.core.session import Session
from srms.ui.router import tabs_for
from srms.ui.screens.login import LoginScreen


class App:
    def __init__(self, root: tk.Tk, cfg: dict):
        self.root = root
        self.cfg = cfg
        self.session = Session()
        self.db = None
        self.current_tabs = []
        self.container = None
        self._shown = None

        root.title("Secure Student Records Management System (SRMS)")
        root.geometry("1120x690")
        root.minsize(920, 580)

        style = ttk.Style()
        for theme in ("vista", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("TNotebook.Tab", padding=(12, 6))
        style.configure("Treeview", rowheight=24)

        root.protocol("WM_DELETE_WINDOW", self.quit)
        flow_guard.set_capture_exclusion(root, cfg["exclude_capture"])
        self.show_login()

    def _reset_container(self) -> None:
        if self.container is not None:
            self.container.destroy()
        self.container = ttk.Frame(self.root)
        self.container.pack(fill="both", expand=True)

    def show_login(self, message: str = None) -> None:
        self._reset_container()
        screen = LoginScreen(self.container, self, message=message)
        screen.pack(fill="both", expand=True)

    def on_authenticated(self, db, session: Session) -> None:
        self.db = db
        self.session = session
        self.show_main()

    def show_main(self) -> None:
        self._reset_container()
        sess = self.session

        header = tk.Frame(self.container, bg="#1f2a44")
        header.pack(fill="x")
        tk.Label(
            header,
            text="SRMS",
            bg="#1f2a44",
            fg="white",
            font=("Segoe UI", 13, "bold"),
        ).pack(side="left", padx=12, pady=8)
        tk.Label(
            header,
            text=f"User: {sess.username}    |    Role: {sess.role}    |    Clearance: {sess.clearance} ({sess.clearance_name})",
            bg="#1f2a44",
            fg="white",
            font=("Segoe UI", 10),
        ).pack(side="left", padx=12)
        ttk.Button(header, text="Logout", command=self.logout).pack(side="right", padx=12, pady=6)

        self.nb = ttk.Notebook(self.container)
        self.nb.pack(fill="both", expand=True, padx=6, pady=6)

        self.current_tabs = []
        for title, factory in tabs_for(sess.role):
            frame = factory(self, self.nb)
            self.nb.add(frame, text=title)
            self.current_tabs.append(frame)

        self._shown = None
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # Global Flow Control: block Save / Print shortcuts across the workspace
        for seq in ("<Control-s>", "<Control-S>", "<Control-p>", "<Control-P>"):
            self.root.bind(seq, self._block_global_export)

        self._on_tab_changed(None)

    def _block_global_export(self, _event):
        if self._shown is not None and hasattr(self._shown, "banner"):
            self._shown.banner.flash_block("Export / print is disabled by Flow Control policy.")
        return "break"

    def _on_tab_changed(self, _event) -> None:
        try:
            current = self.nb.nametowidget(self.nb.select())
        except tk.TclError:
            return

        if self._shown is not None and self._shown is not current:
            try:
                self._shown.on_hide()
            except Exception:
                pass
            flow_guard.clear_clipboard(self.root)

        self._shown = current
        current.on_show()

    def _wipe_state(self) -> None:
        for tab in self.current_tabs:
            try:
                tab.on_hide()
            except Exception:
                pass
        self.current_tabs = []
        self._shown = None
        self.session.clear()
        flow_guard.clear_clipboard(self.root)

    def logout(self) -> None:
        db = self.db
        self.db = None
        if db is not None:
            try:
                db.submit(lambda: db.call("usp_LogoutUser")).result(timeout=5)
            except Exception:
                pass
            db.shutdown()
        self._wipe_state()
        self.show_login()

    def connection_lost(self, err) -> None:
        db, self.db = self.db, None
        if db is not None:
            db.shutdown()
        self._wipe_state()
        self.show_login(err.message)

    def quit(self) -> None:
        if self.db is not None:
            self.logout()
        self.root.destroy()
