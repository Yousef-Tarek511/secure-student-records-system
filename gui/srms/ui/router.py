"""Role-to-Tab RBAC router strictly aligned with the SRMS Security Matrix & Section 5."""
from srms.ui.screens.admin_users import users_screen
from srms.ui.screens.attendance import (
    instructor_attendance_screen,
    student_attendance_screen,
    ta_attendance_screen,
    ta_students_screen,
)
from srms.ui.screens.courses import course_details_screen, public_courses_screen
from srms.ui.screens.grades import grades_screen, student_grades_screen
from srms.ui.screens.profile import profile_screen_factory
from srms.ui.screens.role_requests import RoleRequestScreen, admin_requests_screen
from srms.ui.screens.security_lab import SecurityLab
from srms.ui.screens.statistics import StatsScreen


def tabs_for(role: str):
    """Return ordered list of (tab_title, factory(app, parent)) permitted for `role`."""
    pub = ("Public Courses", public_courses_screen)
    det = ("Course Details", course_details_screen)
    prof = ("My Profile", profile_screen_factory)
    stats = ("Statistics", lambda app, parent: StatsScreen(parent, app))
    lab = ("Security Lab", lambda app, parent: SecurityLab(parent, app))
    req = ("Request Role Upgrade", lambda app, parent: RoleRequestScreen(parent, app))

    if role == "Guest":
        return [pub]

    if role == "Student":
        return [
            prof,
            ("My Attendance", student_attendance_screen),
            ("My Published Grades", student_grades_screen),
            pub,
            det,
            stats,
            req,
            lab,
        ]

    if role == "TA":
        return [
            prof,
            ("My Students", ta_students_screen),
            ("Attendance", ta_attendance_screen),
            pub,
            det,
            stats,
            req,
            lab,
        ]

    if role == "Instructor":
        return [
            prof,
            ("Grades", grades_screen),
            ("Attendance", instructor_attendance_screen),
            pub,
            det,
            stats,
            lab,
        ]

    if role == "Admin":
        return [
            prof,
            ("Manage Users", users_screen),
            ("Pending Role Requests", admin_requests_screen),
            ("Grades", grades_screen),
            ("Attendance", instructor_attendance_screen),
            pub,
            det,
            stats,
            lab,
        ]

    return [pub]
