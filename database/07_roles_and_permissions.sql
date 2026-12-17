-- =====================================================================
-- 07_roles_and_permissions.sql
-- Creates the 5 SQL Roles (GuestRole avoids collision with SQL Server's
-- built-in 'guest' user), maps all 10 demo users WITHOUT LOGIN, and
-- applies least-privilege GRANT, REVOKE, and DENY rules.
-- Note: NO *_Internal procedure is ever granted to any role.
-- =====================================================================

USE SRMS;
GO

-- 1. Create the 5 SQL Roles
IF DATABASE_PRINCIPAL_ID(N'Admin')      IS NULL CREATE ROLE [Admin];
IF DATABASE_PRINCIPAL_ID(N'Instructor') IS NULL CREATE ROLE [Instructor];
IF DATABASE_PRINCIPAL_ID(N'TA')         IS NULL CREATE ROLE [TA];
IF DATABASE_PRINCIPAL_ID(N'Student')    IS NULL CREATE ROLE [Student];
IF DATABASE_PRINCIPAL_ID(N'GuestRole')  IS NULL CREATE ROLE [GuestRole];
GO

-- 2. Create Demo Database Users (WITHOUT LOGIN — impersonated per session)
IF DATABASE_PRINCIPAL_ID(N'admin1') IS NULL CREATE USER [admin1] WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'inst1')  IS NULL CREATE USER [inst1]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'inst2')  IS NULL CREATE USER [inst2]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'ta1')    IS NULL CREATE USER [ta1]    WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'ta2')    IS NULL CREATE USER [ta2]    WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'stud1')  IS NULL CREATE USER [stud1]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'stud2')  IS NULL CREATE USER [stud2]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'stud3')  IS NULL CREATE USER [stud3]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'stud4')  IS NULL CREATE USER [stud4]  WITHOUT LOGIN;
IF DATABASE_PRINCIPAL_ID(N'guest1') IS NULL CREATE USER [guest1] WITHOUT LOGIN;
GO

-- 3. Assign Role Memberships
IF IS_ROLEMEMBER(N'Admin',      N'admin1') = 0 ALTER ROLE [Admin]      ADD MEMBER [admin1];
IF IS_ROLEMEMBER(N'Instructor', N'inst1')  = 0 ALTER ROLE [Instructor] ADD MEMBER [inst1];
IF IS_ROLEMEMBER(N'Instructor', N'inst2')  = 0 ALTER ROLE [Instructor] ADD MEMBER [inst2];
IF IS_ROLEMEMBER(N'TA',         N'ta1')    = 0 ALTER ROLE [TA]         ADD MEMBER [ta1];
IF IS_ROLEMEMBER(N'TA',         N'ta2')    = 0 ALTER ROLE [TA]         ADD MEMBER [ta2];
IF IS_ROLEMEMBER(N'Student',    N'stud1')  = 0 ALTER ROLE [Student]    ADD MEMBER [stud1];
IF IS_ROLEMEMBER(N'Student',    N'stud2')  = 0 ALTER ROLE [Student]    ADD MEMBER [stud2];
IF IS_ROLEMEMBER(N'Student',    N'stud3')  = 0 ALTER ROLE [Student]    ADD MEMBER [stud3];
IF IS_ROLEMEMBER(N'Student',    N'stud4')  = 0 ALTER ROLE [Student]    ADD MEMBER [stud4];
IF IS_ROLEMEMBER(N'GuestRole',  N'guest1') = 0 ALTER ROLE [GuestRole]  ADD MEMBER [guest1];
GO

-- 4. GRANT (Least-privilege per role)
GRANT EXECUTE ON dbo.fn_GetVerifiedUserID         TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT EXECUTE ON dbo.fn_GetTableClassification    TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT EXECUTE ON dbo.fn_RoleRank                  TO [Admin], [Instructor], [TA], [Student], [GuestRole];

GRANT EXECUTE ON dbo.usp_LoginUser                TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT EXECUTE ON dbo.usp_LogoutUser               TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT EXECUTE ON dbo.usp_GetPublicCourseInfo      TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT SELECT  ON dbo.vw_PublicCourseInfo          TO [Admin], [Instructor], [TA], [Student], [GuestRole];

GRANT EXECUTE ON dbo.usp_GetOwnProfile            TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_GetCourseDetails         TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_EditOwnProfile           TO [Admin], [Instructor], [TA];

GRANT EXECUTE ON dbo.usp_GetMyAssignedCourseGrades TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_SaveGradeForAssignedCourse TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_GetInstructorAttendance  TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.usp_SaveInstructorAttendance TO [Admin], [Instructor];

GRANT EXECUTE ON dbo.usp_TA_GetAssignedStudents   TO [TA];
GRANT EXECUTE ON dbo.usp_TA_GetAssignedAttendance TO [TA];
GRANT EXECUTE ON dbo.usp_SaveAttendanceForAssignedCourse TO [TA];

GRANT EXECUTE ON dbo.usp_GetStudentOwnProfile     TO [Student];
GRANT EXECUTE ON dbo.usp_GetStudentOwnAttendance  TO [Student];
GRANT EXECUTE ON dbo.usp_GetMyPublishedGrades     TO [Student];

GRANT EXECUTE ON dbo.usp_AdminManageUsers         TO [Admin];
GRANT EXECUTE ON dbo.usp_Admin_GetPendingRoleRequests TO [Admin];
GRANT EXECUTE ON dbo.usp_Admin_ReviewRoleRequest  TO [Admin];

-- Inference Control
GRANT EXECUTE ON dbo.usp_GetCourseStats           TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_GetDepartmentStats       TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_GetCourseGradeStatistics TO [Admin], [Instructor];
GRANT SELECT  ON dbo.vw_Restricted_CourseStats    TO [Admin], [Instructor], [TA], [Student];
GRANT SELECT  ON dbo.vw_Restricted_DepartmentStats TO [Admin], [Instructor], [TA], [Student];

-- MLS & Flow Control
GRANT EXECUTE ON dbo.usp_MLS_ReadByClassification TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT EXECUTE ON dbo.usp_EnforceNoWriteDown       TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_PreventDownflow          TO [Admin], [Instructor], [TA], [Student];
GRANT EXECUTE ON dbo.usp_TransferClassifiedData   TO [Admin], [Instructor], [TA];
GRANT SELECT  ON dbo.vw_MLS_Courses               TO [Admin], [Instructor], [TA], [Student], [GuestRole];
GRANT SELECT  ON dbo.vw_MLS_Students              TO [Admin], [Instructor], [TA], [Student];
GRANT SELECT  ON dbo.vw_MLS_Grades                TO [Admin], [Instructor];
GRANT SELECT  ON dbo.vw_MLS_RoleRequests          TO [Admin];

-- Part B Role Requests (Student & TA only)
GRANT EXECUTE ON dbo.usp_SubmitRoleRequest        TO [Student], [TA];
GRANT EXECUTE ON dbo.usp_GetMyRoleRequests        TO [Student], [TA];
GO

-- 5. REVOKE & DENY (Explicit Defense-in-Depth)
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.USERS         FROM [Instructor], [TA], [Student], [GuestRole];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.ROLE_REQUESTS FROM [Instructor], [TA], [Student], [GuestRole];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES        FROM [TA], [Student], [GuestRole];
REVOKE SELECT                         ON dbo.COURSE        FROM [GuestRole];

DENY SELECT, INSERT, UPDATE, DELETE ON dbo.USERS              TO [Instructor], [TA], [Student], [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.ROLE_REQUESTS      TO [Instructor], [TA], [Student], [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.SECURITY_AUDIT_LOG TO [Instructor], [TA], [Student], [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES             TO [TA], [Student], [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE         TO [GuestRole];
DENY INSERT, UPDATE, DELETE         ON dbo.ATTENDANCE         TO [Student];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT            TO [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR         TO [Student], [GuestRole];
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.COURSE             TO [GuestRole];

DENY EXECUTE ON dbo.usp_AdminManageUsers              TO [Instructor], [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_EditOwnProfile                TO [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_GetOwnProfile                 TO [GuestRole];
DENY EXECUTE ON dbo.usp_GetCourseDetails              TO [GuestRole];
DENY EXECUTE ON dbo.usp_GetMyAssignedCourseGrades     TO [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_SaveGradeForAssignedCourse    TO [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_GetInstructorAttendance       TO [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_SaveInstructorAttendance      TO [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_SaveAttendanceForAssignedCourse TO [Instructor], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_GetCourseStats                TO [GuestRole];
DENY EXECUTE ON dbo.usp_GetDepartmentStats            TO [GuestRole];
DENY EXECUTE ON dbo.usp_GetCourseGradeStatistics      TO [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_EnforceNoWriteDown            TO [GuestRole];
DENY EXECUTE ON dbo.usp_PreventDownflow               TO [GuestRole];
DENY EXECUTE ON dbo.usp_TransferClassifiedData        TO [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_SubmitRoleRequest             TO [Admin], [Instructor], [GuestRole];
DENY EXECUTE ON dbo.usp_GetMyRoleRequests             TO [Admin], [Instructor], [GuestRole];
DENY EXECUTE ON dbo.usp_Admin_GetPendingRoleRequests  TO [Instructor], [TA], [Student], [GuestRole];
DENY EXECUTE ON dbo.usp_Admin_ReviewRoleRequest       TO [Instructor], [TA], [Student], [GuestRole];

DENY SELECT  ON dbo.vw_MLS_Students                   TO [GuestRole];
DENY SELECT  ON dbo.vw_MLS_Grades                     TO [TA], [Student], [GuestRole];
DENY SELECT  ON dbo.vw_MLS_RoleRequests               TO [Instructor], [TA], [Student], [GuestRole];
GO
