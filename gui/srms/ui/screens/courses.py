"""Course screens (Public Course Info for all roles including Guest; Course Details for non-Guest)."""
from srms.ui.components.proc_screen import ProcScreen


def public_courses_screen(app, parent):
    return ProcScreen(
        parent,
        app,
        title="Public Course Information",
        proc="usp_GetPublicCourseInfo",
        level=0,
        note="Unclassified public course catalog visible to all roles including Guest.",
    )


def course_details_screen(app, parent):
    return ProcScreen(
        parent,
        app,
        title="Course Details",
        proc="usp_GetCourseDetails",
        level=0,
        params=[("Course_ID", "Course ID (blank = all)", "int")],
        note="Full course descriptions (restricted from Guest role via RBAC).",
    )
