"""Profile screen (View: Admin/Instructor/TA/Student | Edit: Admin/Instructor/TA)."""
from tkinter import messagebox

from srms.ui.components.proc_screen import ProcScreen


def profile_screen_factory(app, parent):
    role = app.session.role
    if role == "Student":
        return ProcScreen(
            parent,
            app,
            title="My Profile",
            proc="usp_GetStudentOwnProfile",
            level=1,
            note="Confidential student record (AES-256 decrypted). Read-only per Security Matrix.",
        )

    level = {"Admin": 3, "Instructor": 2, "TA": 1}.get(role, 1)

    def edit_profile(scr: ProcScreen):
        result = scr.ask(
            "Edit My Profile (leave blank to keep unchanged)",
            [
                ("full_name", "New Full Name", "text", ""),
                ("email", "New Email", "text", ""),
                ("password", "New Password", "password", ""),
            ],
        )
        if not result:
            return
        params = {}
        if result["full_name"].strip():
            params["NewFullName"] = result["full_name"].strip()
        if result["email"].strip():
            if "@" not in result["email"]:
                messagebox.showwarning("Check Input", "Please enter a valid email address.", parent=scr)
                return
            params["NewEmail"] = result["email"].strip()
        if result["password"]:
            params["NewPassword"] = result["password"]
        if not params:
            return
        scr.call_then_refresh("usp_EditOwnProfile", params, "Profile updated successfully.")

    return ProcScreen(
        parent,
        app,
        title="My Profile",
        proc="usp_GetOwnProfile",
        level=level,
        actions=[("Edit Profile…", edit_profile)],
        note="View and update your own account profile (enforced via RBAC & AES/SHA-256).",
    )
