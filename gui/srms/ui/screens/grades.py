"""Grades screens (Secret for Instructor/Admin; Published-only Confidential for Student)."""
import decimal
from tkinter import messagebox

from srms.ui.components.dialogs import parse_optional_int
from srms.ui.components.proc_screen import ProcScreen


def student_grades_screen(app, parent):
    return ProcScreen(
        parent,
        app,
        title="My Published Grades",
        proc="usp_GetMyPublishedGrades",
        level=1,
        note="Displays only your published grades (declassified to Confidential; Date Entered is Instructor-only).",
    )


def grades_screen(app, parent):
    def edit_grade(scr: ProcScreen):
        row = scr.need_row()
        if row is None:
            return
        res = scr.ask(
            f"Edit Grade — Student {row['Student_Key']}, Course {row['Course_ID']}",
            [
                ("grade", "Grade (0–100)", "text", row.get("Grade_Value")),
                ("published", "Publish to Student", "check", row.get("Is_Published") in (1, True)),
            ],
        )
        if res:
            _save(scr, row["Student_Key"], row["Course_ID"], res)

    def new_grade(scr: ProcScreen):
        res = scr.ask(
            "Enter New Grade",
            [
                ("student_key", "Student Key", "text", ""),
                ("course_id", "Course ID", "text", ""),
                ("grade", "Grade (0–100)", "text", ""),
                ("published", "Publish to Student", "check", False),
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
        _save(scr, sk, cid, res)

    def _save(scr: ProcScreen, student_key: int, course_id: int, res: dict):
        try:
            grade_val = decimal.Decimal(res["grade"].strip())
            if not (0 <= grade_val <= 100):
                raise ValueError
        except (decimal.InvalidOperation, ValueError):
            messagebox.showwarning("Check Input", "Grade must be a number between 0 and 100.", parent=scr)
            return

        scr.call_then_refresh(
            "usp_SaveGradeForAssignedCourse",
            {
                "Student_Key": student_key,
                "Course_ID": course_id,
                "Grade_Value": grade_val,
                "Is_Published": 1 if res["published"] else 0,
            },
            "Grade saved and encrypted with AES-256.",
        )

    return ProcScreen(
        parent,
        app,
        title="Grades",
        proc="usp_GetMyAssignedCourseGrades",
        level=2,
        params=[("Course_ID", "Course ID (blank = all)", "int")],
        actions=[("Edit Selected Grade…", edit_grade), ("New Grade…", new_grade)],
        note="Secret data (AES-256 encrypted at rest). Requires Secret clearance; copy/export/print are blocked.",
    )
