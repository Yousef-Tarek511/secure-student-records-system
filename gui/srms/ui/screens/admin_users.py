"""Admin User & Role Management screen (Requirement 5.2)."""
from tkinter import messagebox

from srms.core.database import USERNAME_RE
from srms.ui.components.proc_screen import ProcScreen

_ROLES = ["Student", "TA", "Instructor", "Admin", "Guest"]


def users_screen(app, parent):
    def add_user(scr: ProcScreen):
        res = scr.ask(
            "Create New User",
            [
                ("username", "Username", "text", ""),
                ("password", "Password", "password", ""),
                ("role", "Role", "combo", _ROLES),
            ],
        )
        if not res:
            return
        username = res["username"].strip()
        password = res["password"]
        if not USERNAME_RE.match(username):
            messagebox.showwarning(
                "Check Input",
                "Username must be 3–50 characters using letters, digits, dot, hyphen, or underscore only.",
                parent=scr,
            )
            return
        if not password:
            messagebox.showwarning("Check Input", "Password is required.", parent=scr)
            return

        scr.call_then_refresh(
            "usp_AdminManageUsers",
            {
                "Action": "CREATE",
                "TargetUsername": username,
                "Password": password,
                "NewRole": res["role"],
            },
            f"User '{username}' created with role {res['role']}.",
        )

    def change_role(scr: ProcScreen):
        row = scr.need_row()
        if row is None:
            return
        res = scr.ask(
            f"Assign Role — {row['Username']}",
            [("role", "New Role", "combo", _ROLES)],
        )
        if not res:
            return
        if messagebox.askyesno(
            "Confirm Role Change",
            f"Change role of '{row['Username']}' to {res['role']}?",
            parent=scr,
        ):
            scr.call_then_refresh(
                "usp_AdminManageUsers",
                {
                    "Action": "UPDATE_ROLE",
                    "TargetUsername": row["Username"],
                    "NewRole": res["role"],
                },
                f"Role for '{row['Username']}' updated to {res['role']}.",
            )

    return ProcScreen(
        parent,
        app,
        title="Manage Users",
        proc="usp_AdminManageUsers",
        level=3,
        fixed={"Action": "LIST"},
        actions=[("Add User…", add_user), ("Assign / Edit Role…", change_role)],
        note="Top Secret authentication directory. Create accounts and assign/update SQL & application roles.",
    )
