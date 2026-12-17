-- =====================================================================
-- 08_verification_tests.sql
-- Non-destructive security verification suite for SRMS.
-- Every mutating test is wrapped in BEGIN TRANSACTION ... ROLLBACK so
-- running this script NEVER pollutes seed data or audit logs.
-- =====================================================================

USE SRMS;
GO

-- =====================================================================
-- TEST 1: AES-256 Encryption & Decryption Proof (for Report Screenshots)
-- =====================================================================
OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

SELECT
    u.User_ID,
    u.Username_Encrypted,
    CONVERT(NVARCHAR(50), DecryptByKey(u.Username_Encrypted))                            AS Decrypted_Username,
    s.Student_Number_Encrypted,
    CONVERT(NVARCHAR(20), DecryptByKey(s.Student_Number_Encrypted))                      AS Decrypted_Student_ID,
    s.Full_Name,
    s.Phone_Encrypted,
    CONVERT(NVARCHAR(20), DecryptByKey(s.Phone_Encrypted))                               AS Decrypted_Phone,
    g.Course_ID,
    g.Grade_Value_Encrypted,
    CONVERT(DECIMAL(5,2), CONVERT(NVARCHAR(20), DecryptByKey(g.Grade_Value_Encrypted)))  AS Decrypted_Grade,
    g.Is_Published
FROM dbo.STUDENT AS s
INNER JOIN dbo.USERS  AS u ON s.Student_Key = u.Student_Key
INNER JOIN dbo.GRADES AS g ON s.Student_Key = g.Student_Key
ORDER BY g.Course_ID, s.Student_Key;

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO

-- =====================================================================
-- TEST 2: Anti-Spoofing Defense (Login Mismatch + SESSION_CONTEXT Forgery)
-- =====================================================================
EXECUTE AS USER = N'stud1';
    BEGIN TRY
        EXEC dbo.usp_LoginUser @Username = N'stud2', @Password = N'Stud@123';
        SELECT N'FAIL: stud1 logged in as stud2!' AS Test_Result;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Login Spoofing Blocked' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;
REVERT;
GO

-- Critical regression test: guest1 forging SESSION_CONTEXT('User_ID') = 1 (admin1)
EXECUTE AS USER = N'guest1';
    EXEC sys.sp_set_session_context @key = N'User_ID', @value = 1, @read_only = 0;
    BEGIN TRY
        EXEC dbo.usp_MLS_ReadByClassification @TargetLevel = 3;
        SELECT N'FAIL: guest1 spoofed admin1!' AS Test_Result;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: SESSION_CONTEXT Spoofing Blocked (guest1 -> admin1)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;
    EXEC sys.sp_set_session_context @key = N'User_ID', @value = NULL, @read_only = 0;
REVERT;
GO

-- =====================================================================
-- TEST 3: RBAC + Guest Isolation
-- =====================================================================
EXECUTE AS USER = N'guest1';
    EXEC dbo.usp_LoginUser @Username = N'guest1', @Password = N'Guest@123';
    EXEC dbo.usp_GetPublicCourseInfo;

    BEGIN TRY
        SELECT * FROM dbo.COURSE;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Guest Direct COURSE Blocked' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    EXEC dbo.usp_LogoutUser;
REVERT;
GO

-- =====================================================================
-- TEST 4: Student Isolation + MLS NRU + Scoped vw_MLS_Students
-- =====================================================================
EXECUTE AS USER = N'stud1';
    EXEC dbo.usp_LoginUser @Username = N'stud1', @Password = N'Stud@123';
    EXEC dbo.usp_GetStudentOwnProfile;
    EXEC dbo.usp_GetStudentOwnAttendance;
    EXEC dbo.usp_GetMyPublishedGrades;

    -- Must return ONLY stud1's own row (1 row), never other students!
    EXEC dbo.usp_MLS_ReadByClassification @TargetLevel = 1;

    BEGIN TRY
        EXEC dbo.usp_MLS_ReadByClassification @TargetLevel = 2;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: MLS NRU Blocked (Student=1 reading Secret=2)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    BEGIN TRY
        EXEC dbo.usp_EditOwnProfile @NewPassword = N'Hack@123';
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Student Edit Own Profile Blocked' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    EXEC dbo.usp_LogoutUser;
REVERT;
GO

-- =====================================================================
-- TEST 5: TA Isolation (Assigned Courses Only + Zero Access to Grades)
-- =====================================================================
BEGIN TRANSACTION;
EXECUTE AS USER = N'ta1';
    EXEC dbo.usp_LoginUser @Username = N'ta1', @Password = N'Ta@123';
    EXEC dbo.usp_GetOwnProfile;
    EXEC dbo.usp_EditOwnProfile @NewFullName = N'Eng. Karim Adel (Temp Test)';
    EXEC dbo.usp_TA_GetAssignedStudents;
    EXEC dbo.usp_TA_GetAssignedAttendance;

    BEGIN TRY
        EXEC dbo.usp_GetMyAssignedCourseGrades;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: TA View Grades Blocked' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    BEGIN TRY
        EXEC dbo.usp_GetCourseGradeStatistics @Course_ID = 101;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: TA Grade Statistics Blocked' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    EXEC dbo.usp_LogoutUser;
REVERT;
ROLLBACK TRANSACTION;
GO

-- =====================================================================
-- TEST 6: Instructor + MLS No Write Down + Flow Control
-- =====================================================================
BEGIN TRANSACTION;
EXECUTE AS USER = N'inst1';
    EXEC dbo.usp_LoginUser @Username = N'inst1', @Password = N'Inst@123';
    EXEC dbo.usp_GetMyAssignedCourseGrades;
    EXEC dbo.usp_GetInstructorAttendance;

    -- Allowed Up-Flow: STUDENT (1) -> GRADES (2)
    EXEC dbo.usp_TransferClassifiedData
        @Source_Table   = N'STUDENT',
        @Target_Table   = N'GRADES',
        @Record_Summary = N'Test allowed upward flow';

    -- Blocked Downflow: GRADES (2) -> COURSE (0)
    BEGIN TRY
        EXEC dbo.usp_TransferClassifiedData
            @Source_Table   = N'GRADES',
            @Target_Table   = N'COURSE',
            @Record_Summary = N'Test blocked downward flow';
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Flow Control Blocked (GRADES -> COURSE)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    -- Blocked No Write Down: Instructor (2) -> STUDENT (1)
    BEGIN TRY
        EXEC dbo.usp_EnforceNoWriteDown @Target_Table = N'STUDENT';
    END TRY
    BEGIN CATCH
        SELECT N'PASS: MLS NWD Blocked (Instructor -> STUDENT)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    EXEC dbo.usp_LogoutUser;
REVERT;
ROLLBACK TRANSACTION;
GO

-- =====================================================================
-- TEST 7: Inference Control (Query Set Size >= 3)
-- =====================================================================
EXECUTE AS USER = N'ta1';
    EXEC dbo.usp_LoginUser @Username = N'ta1', @Password = N'Ta@123';
    EXEC dbo.usp_GetCourseStats @Course_ID = 101;      -- 4 students -> ALLOWED
    EXEC dbo.usp_GetDepartmentStats @Department = N'Data Science'; -- 3 students -> ALLOWED

    BEGIN TRY
        EXEC dbo.usp_GetCourseStats @Course_ID = 102;  -- 2 students -> BLOCKED
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Inference Control Blocked Course 102 (< 3)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    BEGIN TRY
        EXEC dbo.usp_GetDepartmentStats @Department = N'Cyber Security'; -- 1 student -> BLOCKED
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Inference Control Blocked Cyber Security Dept (< 3)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;

    EXEC dbo.usp_LogoutUser;
REVERT;
GO

-- =====================================================================
-- TEST 8: Flow Control Triggers (Declassification Blocked on GRADES & USERS)
-- =====================================================================
BEGIN TRANSACTION;
    BEGIN TRY
        UPDATE dbo.GRADES SET Classification_Level = 0 WHERE Grade_ID = 1;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Flow Trigger Blocked GRADES (2 -> 0)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;
IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
GO

BEGIN TRANSACTION;
    BEGIN TRY
        UPDATE dbo.USERS SET Classification_Level = 1 WHERE User_ID = 1;
    END TRY
    BEGIN CATCH
        SELECT N'PASS: Flow Trigger Blocked USERS (3 -> 1)' AS Test_Case, ERROR_MESSAGE() AS Security_Result;
    END CATCH;
IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
GO

-- =====================================================================
-- TEST 9: Part B — Role Upgrade Request Full Lifecycle (Rolled Back)
-- =====================================================================
BEGIN TRANSACTION;

EXECUTE AS USER = N'stud2';
    EXEC dbo.usp_LoginUser @Username = N'stud2', @Password = N'Stud@123';
    EXEC dbo.usp_SubmitRoleRequest
        @Requested_Role = N'TA',
        @Reason         = N'Assisting lab sessions and completed Data Mining.',
        @Comments       = N'Available all week';
    EXEC dbo.usp_GetMyRoleRequests;
    EXEC dbo.usp_LogoutUser;
REVERT;

DECLARE @ReqApprove INT = (SELECT MAX(Request_ID) FROM dbo.ROLE_REQUESTS WHERE Status = N'Pending');
DECLARE @ReqDeny    INT = (SELECT MIN(Request_ID) FROM dbo.ROLE_REQUESTS WHERE Status = N'Pending');

EXECUTE AS USER = N'admin1';
    EXEC dbo.usp_LoginUser @Username = N'admin1', @Password = N'Admin@123';
    EXEC dbo.usp_Admin_GetPendingRoleRequests;
    EXEC dbo.usp_Admin_ReviewRoleRequest @Request_ID = @ReqApprove, @Decision = N'Approve';
    EXEC dbo.usp_Admin_ReviewRoleRequest @Request_ID = @ReqDeny,    @Decision = N'Deny';
    EXEC dbo.usp_AdminManageUsers @Action = N'LIST';
    EXEC dbo.usp_LogoutUser;
REVERT;

SELECT
    IS_ROLEMEMBER(N'Student', N'stud2') AS stud2_Is_Student_Role,
    IS_ROLEMEMBER(N'TA',      N'stud2') AS stud2_Is_TA_Role;

ROLLBACK TRANSACTION;
GO
