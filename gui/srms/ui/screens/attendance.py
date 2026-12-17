"""Attendance & TA assigned-students screens."""
from tkinter import messagebox

from srms.ui.components.dialogs import parse_optional_int
from srms.ui.components.proc_screen import ProcScreen


def student_attendance_screen(app, parent):
    return ProcScreen(
        parent,
        app,
        title="My Attendance",
        proc="usp_GetStudentOwnAttendance",
        level=1,
        params=[("Course_ID", "Course ID (blank = all)", "int")],
        note="Your personal attendance records only (read-only).",
    )


def ta_students_screen(app, parent):
    return ProcScreen(
        parent,
        app,
        title="Students in Assigned Courses",
        proc="usp_TA_GetAssignedStudents",
        level=1,
        note="Confidential: displays only students enrolled in courses assigned to you.",
    )


def _manageable_attendance_screen(app, parent, proc_get: str, proc_save: str, title: str, note: str):
    def toggle_status(scr: ProcScreen):
        row = scr.need_row()
        if row is None:
            return
        new_status = 0 if row.get("Status") in (1, True) else 1
        scr.call_then_refresh(
            proc_save,
            {
                "Student_Key": row["Student_Key"],
                "Course_ID": row["Course_ID"],
                "Status": new_status,
                "Attendance_ID": row["Attendance_ID"],
            },
            "Attendance status updated.",
        )

    def add_record(scr: ProcScreen):
        res = scr.ask(
            "New Attendance Record",
            [
                ("student_key", "Student Key", "text", ""),
                ("course_id", "Course ID", "text", ""),
                ("status", "Status", "combo", ["Present", "Absent"]),
            ],
        )
        if not res:
            return
        try:
            sk = parse_optional_int(res["student_key"], "Student Key")
            cid = parse_optional_int(res["course_id"], "Course ID")
            if sk is None or cid is None:
                raise ValueError("Student Key and Course ID are required.")
        except ValueError as exc:
            messagebox.showwarning("Check Input", str(exc), parent=scr)
            return

        scr.call_then_refresh(
            proc_save,
            {
                "Student_Key": sk,
                "Course_ID": cid,
                "Status": 1 if res["status"] == "Present" else 0,
            },
            "Attendance record saved.",
        )

    params = [("Course_ID", "Course ID (blank = all)", "int")] if proc_get == "usp_GetInstructorAttendance" else []
    return ProcScreen(
        parent,
        app,
        title=title,
        proc=proc_get,
        level=1,
        params=params,
        actions=[("Toggle Present / Absent", toggle_status), ("New Record…", add_record)],
        note=note,
    )


def ta_attendance_screen(app, parent):
    return _manageable_attendance_screen(
        app,
        parent,
        proc_get="usp_TA_GetAssignedAttendance",
        proc_save="usp_SaveAttendanceForAssignedCourse",
        title="Attendance (Assigned Courses)",
        note="Confidential: manage attendance strictly for your assigned courses.",
    )


def instructor_attendance_screen(app, parent):
    is_admin = app.session.role == "Admin"
    return _manageable_attendance_screen(
        app,
        parent,
        proc_get="usp_GetInstructorAttendance",
        proc_save="usp_SaveInstructorAttendance",
        title="Attendance (All Courses)" if is_admin else "Attendance (Assigned Courses)",
        note="Confidential attendance records (Admin/Instructor edits are logged as Trusted Subject operations).",
    )
