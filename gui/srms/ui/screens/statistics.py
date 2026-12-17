"""Inference Control screen (Requirement 4.2: Query Set Size >= 3)."""
from tkinter import ttk

from srms.core import flow_guard
from srms.ui.components.proc_screen import ProcScreen


class StatsScreen(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=6)
        self.level = 1

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)

        self.subs = [
            ProcScreen(
                nb,
                app,
                title="Attendance Statistics — Per Course",
                proc="usp_GetCourseStats",
                level=1,
                params=[("Course_ID", "Course ID (blank = all)", "int")],
                note="Inference Control: aggregate queries with fewer than 3 students are blocked (try Course 101 vs 102).",
            ),
            ProcScreen(
                nb,
                app,
                title="Attendance Statistics — Per Department",
                proc="usp_GetDepartmentStats",
                level=1,
                params=[("Department", "Department (blank = all)", "text")],
                note="Inference Control: departments with fewer than 3 students are blocked (try 'Data Science' vs 'Cyber Security').",
            ),
        ]
        tab_names = ["Per Course", "Per Department"]

        # Grade statistics are restricted strictly to Admin & Instructor (TA has NO access to grades)
        if app.session.role in ("Admin", "Instructor"):
            self.subs.append(
                ProcScreen(
                    nb,
                    app,
                    title="Grade Statistics — Per Course",
                    proc="usp_GetCourseGradeStatistics",
                    level=2,
                    params=[("Course_ID", "Course ID (blank = all)", "int")],
                    note="Secret aggregate data: minimum group size of 3 required; copy/export blocked.",
                )
            )
            tab_names.append("Grades (Secret)")

        for screen, label in zip(self.subs, tab_names):
            nb.add(screen, text=label)

        self.nb = nb
        nb.bind("<<NotebookTabChanged>>", self._on_subtab_changed)

    def _current(self):
        return self.nametowidget(self.nb.select())

    def _on_subtab_changed(self, _event) -> None:
        flow_guard.clear_clipboard(self.nb.winfo_toplevel())
        cur = self._current()
        for sub in self.subs:
            if sub is not cur:
                sub.on_hide()

    def on_show(self) -> None:
        # User triggers Load manually so Inference Control denials are clearly demonstrated.
        pass

    def on_hide(self) -> None:
        for sub in self.subs:
            sub.on_hide()
