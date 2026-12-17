-- =====================================================================
-- 04_views_and_mls.sql
-- Helper security functions, RBAC-scoped MLS views, and Inference
-- Control restricted views (minimum query set size = 3).
-- =====================================================================

USE SRMS;
GO

-- =====================================================================
-- 1. Security Helper Functions
-- =====================================================================

-- Binds SESSION_CONTEXT('User_ID') to the real SQL Server database user (USER_NAME()).
-- All public stored procedures execute AS CALLER so USER_NAME() is always the actual
-- impersonated user (e.g., stud1, ta1, inst1, admin1, guest1) and cannot be spoofed.
CREATE OR ALTER FUNCTION dbo.fn_GetVerifiedUserID()
RETURNS INT
AS
BEGIN
    DECLARE @SessionUserID INT = TRY_CONVERT(INT, SESSION_CONTEXT(N'User_ID'));
    DECLARE @DbUser NVARCHAR(128) = USER_NAME();
    DECLARE @MappedUserID INT = NULL;

    IF @SessionUserID IS NULL
        RETURN NULL;

    IF @DbUser NOT IN (N'dbo', N'guest', N'INFORMATION_SCHEMA', N'sys')
    BEGIN
        SELECT @MappedUserID = User_ID
        FROM dbo.USERS
        WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(@DbUser AS NVARCHAR(50)));

        IF @MappedUserID IS NULL OR @MappedUserID <> @SessionUserID
            RETURN NULL;
    END;

    RETURN @SessionUserID;
END;
GO

CREATE OR ALTER FUNCTION dbo.fn_GetTableClassification (@Table_Name NVARCHAR(128))
RETURNS TINYINT
AS
BEGIN
    DECLARE @T NVARCHAR(128) = UPPER(REPLACE(REPLACE(REPLACE(@Table_Name, N'dbo.', N''), N'[', N''), N']', N''));

    RETURN CAST(CASE @T
        WHEN N'COURSE'             THEN 0
        WHEN N'STUDENT'            THEN 1
        WHEN N'INSTRUCTOR'         THEN 1
        WHEN N'ATTENDANCE'         THEN 1
        WHEN N'STUDENT_COURSE'     THEN 1
        WHEN N'COURSE_TA'          THEN 1
        WHEN N'COURSE_INSTRUCTOR'  THEN 1
        WHEN N'GRADES'             THEN 2
        WHEN N'USERS'              THEN 3
        WHEN N'ROLE_REQUESTS'      THEN 3
        WHEN N'SECURITY_AUDIT_LOG' THEN 3
        ELSE NULL
    END AS TINYINT);
END;
GO

CREATE OR ALTER FUNCTION dbo.fn_RoleRank (@Role NVARCHAR(20))
RETURNS INT
AS
BEGIN
    RETURN CASE @Role
        WHEN N'Guest'      THEN 0
        WHEN N'Student'    THEN 1
        WHEN N'TA'         THEN 2
        WHEN N'Instructor' THEN 3
        WHEN N'Admin'      THEN 4
        ELSE -1
    END;
END;
GO

-- =====================================================================
-- 2. Role-Restricted & Declassified Views
-- =====================================================================

-- 2.1 Public Course Info (Unclassified = 0, visible to Guest and all roles)
CREATE OR ALTER VIEW dbo.vw_PublicCourseInfo
AS
SELECT
    Course_ID,
    Course_Name,
    Public_Info
FROM dbo.COURSE
WHERE Classification_Level = 0;
GO

-- 2.2 Student Own Attendance (Confidential = 1 <= Student Clearance = 1)
CREATE OR ALTER VIEW dbo.vw_StudentOwnAttendance
AS
SELECT
    A.Attendance_ID,
    C.Course_ID,
    C.Course_Name,
    A.Status,
    CASE WHEN A.Status = 1 THEN N'Present' ELSE N'Absent' END AS Attendance_Status,
    A.Date_Recorded
FROM dbo.ATTENDANCE AS A
INNER JOIN dbo.USERS  AS U ON A.Student_Key = U.Student_Key
INNER JOIN dbo.COURSE AS C ON A.Course_ID   = C.Course_ID
WHERE U.User_ID = dbo.fn_GetVerifiedUserID()
  AND U.User_Role = N'Student'
  AND A.Classification_Level <= U.Clearance_Level
  AND C.Classification_Level <= U.Clearance_Level;
GO

-- 2.3 Student Published Grades (Explicitly declassified to Confidential = 1 once Is_Published = 1;
--     Date_Entered is Instructor-only and withheld from students)
CREATE OR ALTER VIEW dbo.vw_StudentPublishedGrades
AS
SELECT
    G.Grade_ID,
    U.User_ID,
    S.Student_Key,
    C.Course_ID,
    C.Course_Name,
    G.Grade_Value_Encrypted,
    1 AS Effective_Classification_Level
FROM dbo.GRADES  AS G
INNER JOIN dbo.STUDENT AS S ON G.Student_Key = S.Student_Key
INNER JOIN dbo.USERS   AS U ON S.Student_Key = U.Student_Key
INNER JOIN dbo.COURSE  AS C ON G.Course_ID   = C.Course_ID
WHERE G.Is_Published = 1
  AND U.User_ID = dbo.fn_GetVerifiedUserID()
  AND U.User_Role = N'Student'
  AND U.Clearance_Level >= 1;
GO

-- 2.4 TA Assigned Course Students (Confidential = 1, strictly assigned courses only)
CREATE OR ALTER VIEW dbo.vw_TA_AssignedCourseStudents
AS
SELECT
    C.Course_ID,
    C.Course_Name,
    S.Student_Key,
    S.Full_Name,
    S.Email,
    S.Department
FROM dbo.COURSE_TA AS CTA
INNER JOIN dbo.USERS          AS U  ON CTA.TA_User_ID = U.User_ID
INNER JOIN dbo.COURSE         AS C  ON CTA.Course_ID  = C.Course_ID
INNER JOIN dbo.STUDENT_COURSE AS SC ON C.Course_ID    = SC.Course_ID
INNER JOIN dbo.STUDENT        AS S  ON SC.Student_Key = S.Student_Key
WHERE CTA.TA_User_ID = dbo.fn_GetVerifiedUserID()
  AND U.User_Role = N'TA'
  AND SC.Is_Active = 1
  AND CTA.Classification_Level <= U.Clearance_Level
  AND SC.Classification_Level  <= U.Clearance_Level
  AND S.Classification_Level   <= U.Clearance_Level;
GO

-- 2.5 TA Assigned Course Attendance (Confidential = 1, strictly assigned courses only)
CREATE OR ALTER VIEW dbo.vw_TA_AssignedCourseAttendance
AS
SELECT
    A.Attendance_ID,
    C.Course_ID,
    C.Course_Name,
    S.Student_Key,
    S.Full_Name,
    A.Status,
    CASE WHEN A.Status = 1 THEN N'Present' ELSE N'Absent' END AS Attendance_Status,
    A.Date_Recorded
FROM dbo.ATTENDANCE AS A
INNER JOIN dbo.COURSE_TA      AS CTA ON A.Course_ID   = CTA.Course_ID
INNER JOIN dbo.USERS          AS U   ON CTA.TA_User_ID = U.User_ID
INNER JOIN dbo.STUDENT_COURSE AS SC  ON A.Student_Key = SC.Student_Key AND A.Course_ID = SC.Course_ID
INNER JOIN dbo.STUDENT        AS S   ON A.Student_Key = S.Student_Key
INNER JOIN dbo.COURSE         AS C   ON A.Course_ID   = C.Course_ID
WHERE CTA.TA_User_ID = dbo.fn_GetVerifiedUserID()
  AND U.User_Role = N'TA'
  AND SC.Is_Active = 1
  AND A.Classification_Level   <= U.Clearance_Level
  AND CTA.Classification_Level <= U.Clearance_Level
  AND SC.Classification_Level  <= U.Clearance_Level;
GO

-- =====================================================================
-- 3. Classification-Based MLS Views (Enforce BOTH No Read Up AND RBAC Scoping)
-- =====================================================================

-- Level 0 (Unclassified): Public courses
CREATE OR ALTER VIEW dbo.vw_MLS_Courses
AS
SELECT
    C.Course_ID,
    C.Course_Name,
    C.Public_Info,
    C.Classification_Level
FROM dbo.COURSE AS C
INNER JOIN dbo.USERS AS U ON U.User_ID = dbo.fn_GetVerifiedUserID()
WHERE C.Classification_Level <= U.Clearance_Level;
GO

-- Level 1 (Confidential): Students (RBAC-scoped so Student sees own row only,
-- TA sees assigned courses' students only, Instructor sees assigned courses' students, Admin sees all)
CREATE OR ALTER VIEW dbo.vw_MLS_Students
AS
SELECT
    S.Student_Key,
    S.Full_Name,
    S.Email,
    S.Department,
    S.Classification_Level
FROM dbo.STUDENT AS S
INNER JOIN dbo.USERS AS U ON U.User_ID = dbo.fn_GetVerifiedUserID()
WHERE S.Classification_Level <= U.Clearance_Level
  AND (
        U.User_Role = N'Admin'
     OR (U.User_Role = N'Student' AND S.Student_Key = U.Student_Key)
     OR (U.User_Role = N'TA' AND EXISTS (
            SELECT 1
            FROM dbo.COURSE_TA AS CTA
            INNER JOIN dbo.STUDENT_COURSE AS SC
                ON CTA.Course_ID = SC.Course_ID AND SC.Is_Active = 1
            WHERE CTA.TA_User_ID = U.User_ID
              AND SC.Student_Key = S.Student_Key
        ))
     OR (U.User_Role = N'Instructor' AND EXISTS (
            SELECT 1
            FROM dbo.COURSE_INSTRUCTOR AS CI
            INNER JOIN dbo.STUDENT_COURSE AS SC
                ON CI.Course_ID = SC.Course_ID AND SC.Is_Active = 1
            WHERE CI.Instructor_User_ID = U.User_ID
              AND SC.Student_Key = S.Student_Key
        ))
  );
GO

-- Level 2 (Secret): Grades metadata (Admin sees all; Instructor sees assigned courses only)
CREATE OR ALTER VIEW dbo.vw_MLS_Grades
AS
SELECT
    G.Grade_ID,
    G.Student_Key,
    G.Course_ID,
    G.Is_Published,
    G.Date_Entered,
    G.Classification_Level
FROM dbo.GRADES AS G
INNER JOIN dbo.USERS AS U ON U.User_ID = dbo.fn_GetVerifiedUserID()
WHERE G.Classification_Level <= U.Clearance_Level
  AND (
        U.User_Role = N'Admin'
     OR (U.User_Role = N'Instructor' AND EXISTS (
            SELECT 1
            FROM dbo.COURSE_INSTRUCTOR AS CI
            WHERE CI.Instructor_User_ID = U.User_ID
              AND CI.Course_ID = G.Course_ID
        ))
  );
GO

-- Level 3 (Top Secret): Role Requests (Admin only)
CREATE OR ALTER VIEW dbo.vw_MLS_RoleRequests
AS
SELECT
    R.Request_ID,
    R.User_ID,
    R.[Current_Role],
    R.Requested_Role,
    R.Reason,
    R.Date_Submitted,
    R.Status,
    R.Classification_Level
FROM dbo.ROLE_REQUESTS AS R
INNER JOIN dbo.USERS AS U ON U.User_ID = dbo.fn_GetVerifiedUserID()
WHERE R.Classification_Level <= U.Clearance_Level
  AND U.User_Role = N'Admin';
GO

-- =====================================================================
-- 4. Inference Control Restricted Views (Query Set Size >= 3)
-- =====================================================================

CREATE OR ALTER VIEW dbo.vw_Restricted_CourseStats
AS
SELECT
    C.Course_ID,
    C.Course_Name,
    COUNT(DISTINCT SC.Student_Key) AS Student_Count,
    COUNT(A.Attendance_ID)         AS Attendance_Records,
    CAST(AVG(CASE
                WHEN A.Attendance_ID IS NULL THEN NULL
                WHEN A.Status = 1 THEN 100.0
                ELSE 0.0
             END) AS DECIMAL(5,2)) AS Attendance_Rate_Pct
FROM dbo.COURSE AS C
INNER JOIN dbo.STUDENT_COURSE AS SC ON C.Course_ID = SC.Course_ID AND SC.Is_Active = 1
LEFT  JOIN dbo.ATTENDANCE     AS A  ON A.Course_ID = SC.Course_ID AND A.Student_Key = SC.Student_Key
GROUP BY C.Course_ID, C.Course_Name
HAVING COUNT(DISTINCT SC.Student_Key) >= 3;
GO

CREATE OR ALTER VIEW dbo.vw_Restricted_DepartmentStats
AS
SELECT
    S.Department,
    COUNT(DISTINCT S.Student_Key) AS Student_Count,
    COUNT(A.Attendance_ID)        AS Attendance_Records,
    CAST(AVG(CASE
                WHEN A.Attendance_ID IS NULL THEN NULL
                WHEN A.Status = 1 THEN 100.0
                ELSE 0.0
             END) AS DECIMAL(5,2)) AS Attendance_Rate_Pct
FROM dbo.STUDENT AS S
LEFT JOIN dbo.ATTENDANCE AS A ON A.Student_Key = S.Student_Key
GROUP BY S.Department
HAVING COUNT(DISTINCT S.Student_Key) >= 3;
GO
