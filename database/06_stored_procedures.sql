-- =====================================================================
-- 06_stored_procedures.sql
-- All SRMS stored procedures:
--   - Every public usp_* runs AS CALLER so dbo.fn_GetVerifiedUserID()
--     binds SESSION_CONTEXT('User_ID') to the real SQL Server USER_NAME().
--   - Privileged AES key decryption and user/role DDL are isolated inside
--     *_Internal procedures (WITH EXECUTE AS OWNER) with NO direct GRANT,
--     reachable strictly via ownership chaining after caller verification.
-- =====================================================================

USE SRMS;
GO

-- =====================================================================
-- 1. Authentication (Login / Logout)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_LoginUser_Internal
    @Username NVARCHAR(50),
    @Password NVARCHAR(100)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserHash VARBINARY(64) = HASHBYTES('SHA2_256', @Username);
    DECLARE @PassHash VARBINARY(64) = HASHBYTES('SHA2_256', @Password);
    DECLARE @UserID INT, @UserRole NVARCHAR(20), @Clearance INT, @DecryptedUsername NVARCHAR(50);

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            @UserID            = User_ID,
            @UserRole          = User_Role,
            @Clearance         = Clearance_Level,
            @DecryptedUsername = CONVERT(NVARCHAR(50), DecryptByKey(Username_Encrypted))
        FROM dbo.USERS
        WHERE Username_Hash = @UserHash
          AND Password_Hash = @PassHash;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;

    IF @UserID IS NULL OR @DecryptedUsername <> @Username
        THROW 50010, 'Authentication failed: Invalid username or password.', 1;

    EXEC sys.sp_set_session_context @key = N'User_ID', @value = @UserID, @read_only = 0;

    SELECT
        @UserID            AS User_ID,
        @DecryptedUsername AS Username,
        @UserRole          AS User_Role,
        @Clearance         AS Clearance_Level;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_LoginUser
    @Username NVARCHAR(50),
    @Password NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @DbUser NVARCHAR(128) = USER_NAME();

    IF @DbUser NOT IN (N'dbo', N'guest', N'INFORMATION_SCHEMA', N'sys') AND @DbUser <> @Username
        THROW 50011, 'Authentication failed: Database user mismatch with login username.', 1;

    EXEC dbo.usp_LoginUser_Internal
        @Username = @Username,
        @Password = @Password;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_LogoutUser
AS
BEGIN
    SET NOCOUNT ON;
    EXEC sys.sp_set_session_context @key = N'User_ID', @value = NULL, @read_only = 0;
    EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = NULL, @read_only = 0;
END;
GO

-- =====================================================================
-- 2. MLS (NRU / NWD) & Flow Control Procedures
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_MLS_ReadByClassification
    @TargetLevel TINYINT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @TargetLevel NOT IN (0, 1, 2, 3)
        THROW 50070, 'Validation Error: Classification level must be 0, 1, 2, or 3.', 1;

    IF @Clearance < @TargetLevel
        THROW 50071, 'MLS No Read Up (NRU) Violation: Your clearance level is lower than the requested classification.', 1;

    IF      @TargetLevel = 0 SELECT * FROM dbo.vw_MLS_Courses      ORDER BY Course_ID;
    ELSE IF @TargetLevel = 1 SELECT * FROM dbo.vw_MLS_Students     ORDER BY Student_Key;
    ELSE IF @TargetLevel = 2 SELECT * FROM dbo.vw_MLS_Grades       ORDER BY Grade_ID;
    ELSE IF @TargetLevel = 3 SELECT * FROM dbo.vw_MLS_RoleRequests ORDER BY Request_ID;
END;
GO

-- Bell-LaPadula No Write Down (NWD): Subject_Clearance <= Target_Object_Classification
CREATE OR ALTER PROCEDURE dbo.usp_EnforceNoWriteDown
    @Target_Table NVARCHAR(128),
    @Silent       BIT = 0
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT, @TargetClass TINYINT, @Msg NVARCHAR(400);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50040, 'RBAC Violation: Guests are not allowed to perform write operations.', 1;

    SET @TargetClass = dbo.fn_GetTableClassification(@Target_Table);

    IF @TargetClass IS NULL
        THROW 50041, 'Validation Error: Unknown target table.', 1;

    IF @Clearance > @TargetClass
    BEGIN
        SET @Msg = CONCAT(N'MLS No Write Down (NWD) Violation: subject clearance (', @Clearance,
                          N') is higher than target classification (', @TargetClass,
                          N') of ', @Target_Table, N'.');
        INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Target_Object, Outcome, Details)
        VALUES (@UserID, N'NO_WRITE_DOWN', @Target_Table, N'BLOCKED', @Msg);

        THROW 50042, @Msg, 1;
    END;

    IF @Silent = 0
    BEGIN
        SELECT
            @Role        AS User_Role,
            @Clearance   AS Subject_Clearance,
            @Target_Table AS Target_Table,
            @TargetClass AS Object_Classification,
            N'Write Allowed' AS Result;
    END;
END;
GO

-- Flow Control: Prevent Downflow (Target_Class >= Source_Class) + NRU on Source
CREATE OR ALTER PROCEDURE dbo.usp_PreventDownflow
    @Source_Table NVARCHAR(128),
    @Target_Table NVARCHAR(128),
    @Silent       BIT = 0
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT, @SrcClass TINYINT, @TgtClass TINYINT, @Msg NVARCHAR(400);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50043, 'RBAC Violation: Guests are not allowed to move data.', 1;

    SET @SrcClass = dbo.fn_GetTableClassification(@Source_Table);
    SET @TgtClass = dbo.fn_GetTableClassification(@Target_Table);

    IF @SrcClass IS NULL OR @TgtClass IS NULL
        THROW 50044, 'Validation Error: Unknown source or target table.', 1;

    IF @Clearance < @SrcClass
    BEGIN
        SET @Msg = N'MLS No Read Up (NRU) Violation: Clearance is lower than the source classification.';
        INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Source_Object, Target_Object, Outcome, Details)
        VALUES (@UserID, N'FLOW_CONTROL', @Source_Table, @Target_Table, N'BLOCKED', @Msg);
        THROW 50046, @Msg, 1;
    END;

    IF @TgtClass < @SrcClass
    BEGIN
        SET @Msg = CONCAT(N'Flow Control Violation: Downflow from ', @Source_Table, N' (level ', @SrcClass,
                          N') to ', @Target_Table, N' (level ', @TgtClass, N') is blocked.');
        INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Source_Object, Target_Object, Outcome, Details)
        VALUES (@UserID, N'FLOW_CONTROL', @Source_Table, @Target_Table, N'BLOCKED', @Msg);
        THROW 50045, @Msg, 1;
    END;

    INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Source_Object, Target_Object, Outcome, Details)
    VALUES (@UserID, N'FLOW_CONTROL', @Source_Table, @Target_Table, N'ALLOWED', N'Valid non-downward data flow verified.');

    IF @Silent = 0
    BEGIN
        SELECT
            @Source_Table AS Source_Table,
            @SrcClass     AS Source_Classification,
            @Target_Table AS Target_Table,
            @TgtClass     AS Target_Classification,
            N'Flow Allowed' AS Result;
    END;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_TransferClassifiedData
    @Source_Table   NVARCHAR(128),
    @Target_Table   NVARCHAR(128),
    @Record_Summary NVARCHAR(300)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    EXEC dbo.usp_PreventDownflow
        @Source_Table = @Source_Table,
        @Target_Table = @Target_Table,
        @Silent = 1;

    INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Source_Object, Target_Object, Outcome, Details)
    VALUES (@UserID, N'DATA_TRANSFER', @Source_Table, @Target_Table, N'COMPLETED', @Record_Summary);

    SELECT
        @Source_Table                AS Source_Table,
        @Target_Table                AS Target_Table,
        N'Transfer Completed Safely' AS Transfer_Status;
END;
GO

-- =====================================================================
-- 3. Courses (Public Info for all roles; Full Details for non-Guest)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_GetPublicCourseInfo
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL
        THROW 50016, 'RBAC Violation: Invalid user account.', 1;

    SELECT
        C.Course_ID,
        C.Course_Name,
        C.Public_Info
    FROM dbo.COURSE AS C
    WHERE C.Classification_Level <= @Clearance
      AND C.Classification_Level = 0
    ORDER BY C.Course_ID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetCourseDetails
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50017, 'RBAC Violation: Guests can only view public course information.', 1;

    SELECT
        C.Course_ID,
        C.Course_Name,
        C.Description,
        C.Public_Info
    FROM dbo.COURSE AS C
    WHERE C.Classification_Level <= @Clearance
      AND (@Course_ID IS NULL OR C.Course_ID = @Course_ID)
    ORDER BY C.Course_ID;
END;
GO

-- =====================================================================
-- 4. Student Procedures (Own Profile, Own Attendance, Published Grades)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_GetStudentOwnProfile_Internal
    @VerifiedUserID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            S.Student_Key,
            CONVERT(NVARCHAR(20), DecryptByKey(S.Student_Number_Encrypted)) AS Student_Number,
            CONVERT(NVARCHAR(50), DecryptByKey(U.Username_Encrypted))       AS Username,
            S.Full_Name,
            S.Email,
            CONVERT(NVARCHAR(20), DecryptByKey(S.Phone_Encrypted))          AS Phone,
            S.DOB,
            S.Department,
            S.Clearance_Level
        FROM dbo.USERS AS U
        INNER JOIN dbo.STUDENT AS S ON U.Student_Key = S.Student_Key
        WHERE U.User_ID = @VerifiedUserID
          AND U.User_Role = N'Student'
          AND S.Classification_Level <= U.Clearance_Level;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetStudentOwnProfile
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE User_ID = @UserID AND User_Role = N'Student')
        THROW 50002, 'RBAC Violation: Student role required.', 1;

    EXEC dbo.usp_GetStudentOwnProfile_Internal @VerifiedUserID = @UserID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetStudentOwnAttendance
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE User_ID = @UserID AND User_Role = N'Student')
        THROW 50002, 'RBAC Violation: Student role required.', 1;

    SELECT
        Attendance_ID,
        Course_ID,
        Course_Name,
        Status,
        Attendance_Status,
        Date_Recorded
    FROM dbo.vw_StudentOwnAttendance
    WHERE (@Course_ID IS NULL OR Course_ID = @Course_ID)
    ORDER BY Date_Recorded DESC;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetMyPublishedGrades_Internal
    @VerifiedUserID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            C.Course_ID,
            C.Course_Name,
            CONVERT(DECIMAL(5,2), CONVERT(NVARCHAR(20), DecryptByKey(G.Grade_Value_Encrypted))) AS Published_Grade
        FROM dbo.GRADES  AS G
        INNER JOIN dbo.STUDENT AS S ON G.Student_Key = S.Student_Key
        INNER JOIN dbo.USERS   AS U ON S.Student_Key = U.Student_Key
        INNER JOIN dbo.COURSE  AS C ON G.Course_ID   = C.Course_ID
        WHERE G.Is_Published = 1
          AND U.User_ID = @VerifiedUserID
          AND U.User_Role = N'Student'
          AND U.Clearance_Level >= 1
        ORDER BY C.Course_ID;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetMyPublishedGrades
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE User_ID = @UserID AND User_Role = N'Student')
        THROW 50002, 'RBAC Violation: Student role required.', 1;

    EXEC dbo.usp_GetMyPublishedGrades_Internal @VerifiedUserID = @UserID;
END;
GO

-- =====================================================================
-- 5. Own Profile (View: Admin/Instructor/TA/Student | Edit: Admin/Instructor/TA)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_GetOwnProfile_Internal
    @VerifiedUserID INT,
    @Role           NVARCHAR(20),
    @InstructorID   INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        IF @Role = N'Instructor' AND @InstructorID IS NOT NULL
        BEGIN
            SELECT
                U.User_ID,
                CONVERT(NVARCHAR(50), DecryptByKey(U.Username_Encrypted)) AS Username,
                U.User_Role,
                I.Instructor_ID,
                I.Full_Name,
                I.Email,
                I.Clearance_Level
            FROM dbo.USERS AS U
            INNER JOIN dbo.INSTRUCTOR AS I ON U.Instructor_ID = I.Instructor_ID
            WHERE U.User_ID = @VerifiedUserID;
        END
        ELSE
        BEGIN
            SELECT
                User_ID,
                CONVERT(NVARCHAR(50), DecryptByKey(Username_Encrypted)) AS Username,
                Full_Name,
                Email,
                User_Role,
                Clearance_Level
            FROM dbo.USERS
            WHERE User_ID = @VerifiedUserID;
        END;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetOwnProfile
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @InstructorID INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @InstructorID = Instructor_ID
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50014, 'RBAC Violation: Guests are not allowed to view profiles.', 1;

    IF @Role = N'Student'
    BEGIN
        EXEC dbo.usp_GetStudentOwnProfile_Internal @VerifiedUserID = @UserID;
        RETURN;
    END;

    EXEC dbo.usp_GetOwnProfile_Internal
        @VerifiedUserID = @UserID,
        @Role           = @Role,
        @InstructorID   = @InstructorID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_EditOwnProfile_Internal
    @VerifiedUserID INT,
    @Role           NVARCHAR(20),
    @InstructorID   INT,
    @NewFullName    NVARCHAR(100) = NULL,
    @NewEmail       NVARCHAR(100) = NULL,
    @NewPassword    NVARCHAR(100) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        IF @NewPassword IS NOT NULL
        BEGIN
            OPEN SYMMETRIC KEY SRMS_AES_Key
            DECRYPTION BY CERTIFICATE SRMS_Cert;

            UPDATE dbo.USERS
            SET Password_Encrypted = EncryptByKey(Key_GUID(N'SRMS_AES_Key'), @NewPassword),
                Password_Hash      = HASHBYTES('SHA2_256', @NewPassword)
            WHERE User_ID = @VerifiedUserID;

            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        END;

        IF @NewFullName IS NOT NULL OR @NewEmail IS NOT NULL
        BEGIN
            UPDATE dbo.USERS
            SET Full_Name = COALESCE(@NewFullName, Full_Name),
                Email     = COALESCE(@NewEmail, Email)
            WHERE User_ID = @VerifiedUserID;

            IF @Role = N'Instructor' AND @InstructorID IS NOT NULL
            BEGIN
                UPDATE dbo.INSTRUCTOR
                SET Full_Name = COALESCE(@NewFullName, Full_Name),
                    Email     = COALESCE(@NewEmail, Email)
                WHERE Instructor_ID = @InstructorID;

                INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Target_Object, Outcome, Details)
                VALUES (@VerifiedUserID, N'TRUSTED_SUBJECT_WRITE', N'INSTRUCTOR', N'ALLOWED',
                        N'Instructor updated own INSTRUCTOR profile record.');
            END;
        END;

        COMMIT TRANSACTION;

        SELECT User_ID, Full_Name, Email, User_Role, N'Profile Updated' AS Status
        FROM dbo.USERS
        WHERE User_ID = @VerifiedUserID;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_EditOwnProfile
    @NewFullName NVARCHAR(100) = NULL,
    @NewEmail    NVARCHAR(100) = NULL,
    @NewPassword NVARCHAR(100) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @InstructorID INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @InstructorID = Instructor_ID
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor', N'TA')
        THROW 50015, 'RBAC Violation: Only Admin, Instructor, and TA can edit their own profile.', 1;

    -- Enforce No Write Down on USERS (Level 3: allowed for TA=1, Instructor=2, Admin=3)
    EXEC dbo.usp_EnforceNoWriteDown @Target_Table = N'USERS', @Silent = 1;

    EXEC dbo.usp_EditOwnProfile_Internal
        @VerifiedUserID = @UserID,
        @Role           = @Role,
        @InstructorID   = @InstructorID,
        @NewFullName    = @NewFullName,
        @NewEmail       = @NewEmail,
        @NewPassword    = @NewPassword;
END;
GO

-- =====================================================================
-- 6. TA Procedures (Assigned Students & Assigned Attendance Only; No Grades)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_TA_GetAssignedStudents
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE User_ID = @UserID AND User_Role = N'TA')
        THROW 50002, 'RBAC Violation: TA role required.', 1;

    SELECT Course_ID, Course_Name, Student_Key, Full_Name, Email, Department
    FROM dbo.vw_TA_AssignedCourseStudents
    ORDER BY Course_ID, Student_Key;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_TA_GetAssignedAttendance
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE User_ID = @UserID AND User_Role = N'TA')
        THROW 50002, 'RBAC Violation: TA role required.', 1;

    SELECT Attendance_ID, Course_ID, Course_Name, Student_Key, Full_Name, Status, Attendance_Status, Date_Recorded
    FROM dbo.vw_TA_AssignedCourseAttendance
    ORDER BY Course_ID, Student_Key, Date_Recorded DESC;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_SaveAttendanceForAssignedCourse
    @Student_Key   INT,
    @Course_ID     INT,
    @Status        BIT,
    @Attendance_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role <> N'TA'
        THROW 50002, 'RBAC Violation: TA role required.', 1;

    -- Enforce No Write Down on ATTENDANCE (TA Clearance 1 <= ATTENDANCE Level 1)
    EXEC dbo.usp_EnforceNoWriteDown @Target_Table = N'ATTENDANCE', @Silent = 1;

    IF @Student_Key IS NULL OR @Course_ID IS NULL OR @Status IS NULL
        THROW 50004, 'Validation Error: Required attendance information is missing.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.COURSE_TA
        WHERE TA_User_ID = @UserID AND Course_ID = @Course_ID AND Classification_Level <= @Clearance
    )
        THROW 50005, 'RBAC Violation: You are not assigned to this course.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.STUDENT_COURSE
        WHERE Student_Key = @Student_Key AND Course_ID = @Course_ID AND Is_Active = 1 AND Classification_Level <= @Clearance
    )
        THROW 50006, 'Validation Error: Student is not enrolled in this course.', 1;

    IF @Attendance_ID IS NULL
    BEGIN
        INSERT INTO dbo.ATTENDANCE (Student_Key, Course_ID, Status, Classification_Level)
        VALUES (@Student_Key, @Course_ID, @Status, 1);

        SELECT CONVERT(INT, SCOPE_IDENTITY()) AS Attendance_ID;
    END
    ELSE
    BEGIN
        UPDATE dbo.ATTENDANCE
        SET Status = @Status
        WHERE Attendance_ID = @Attendance_ID
          AND Student_Key   = @Student_Key
          AND Course_ID     = @Course_ID;

        IF @@ROWCOUNT = 0
            THROW 50007, 'Validation Error: Attendance record not found or access denied.', 1;

        SELECT @Attendance_ID AS Attendance_ID;
    END;
END;
GO

-- =====================================================================
-- 7. Instructor & Admin Grades + Attendance Procedures
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_GetMyAssignedCourseGrades_Internal
    @VerifiedUserID INT,
    @Role           NVARCHAR(20),
    @Clearance      INT,
    @Course_ID      INT = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        IF @Role = N'Admin'
        BEGIN
            SELECT
                C.Course_ID,
                C.Course_Name,
                S.Student_Key,
                S.Full_Name,
                CONVERT(DECIMAL(5,2), CONVERT(NVARCHAR(20), DecryptByKey(G.Grade_Value_Encrypted))) AS Grade_Value,
                G.Is_Published,
                G.Date_Entered
            FROM dbo.GRADES AS G
            INNER JOIN dbo.COURSE  AS C ON G.Course_ID   = C.Course_ID
            INNER JOIN dbo.STUDENT AS S ON G.Student_Key = S.Student_Key
            WHERE G.Classification_Level <= @Clearance
              AND (@Course_ID IS NULL OR G.Course_ID = @Course_ID)
            ORDER BY C.Course_ID, S.Student_Key;
        END
        ELSE
        BEGIN
            SELECT
                C.Course_ID,
                C.Course_Name,
                S.Student_Key,
                S.Full_Name,
                CONVERT(DECIMAL(5,2), CONVERT(NVARCHAR(20), DecryptByKey(G.Grade_Value_Encrypted))) AS Grade_Value,
                G.Is_Published,
                G.Date_Entered
            FROM dbo.USERS AS U
            INNER JOIN dbo.COURSE_INSTRUCTOR AS CI ON U.User_ID    = CI.Instructor_User_ID
            INNER JOIN dbo.COURSE            AS C  ON CI.Course_ID = C.Course_ID
            INNER JOIN dbo.GRADES            AS G  ON C.Course_ID  = G.Course_ID
            INNER JOIN dbo.STUDENT           AS S  ON G.Student_Key = S.Student_Key
            WHERE U.User_ID = @VerifiedUserID
              AND CI.Classification_Level <= @Clearance
              AND G.Classification_Level  <= @Clearance
              AND (@Course_ID IS NULL OR C.Course_ID = @Course_ID)
            ORDER BY C.Course_ID, S.Student_Key;
        END;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetMyAssignedCourseGrades
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50002, 'RBAC Violation: Admin or Instructor role required.', 1;

    IF @Clearance < 2
        THROW 50003, 'MLS No Read Up (NRU) Violation: Secret clearance level (2) required.', 1;

    EXEC dbo.usp_GetMyAssignedCourseGrades_Internal
        @VerifiedUserID = @UserID,
        @Role           = @Role,
        @Clearance      = @Clearance,
        @Course_ID      = @Course_ID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_SaveGradeForAssignedCourse_Internal
    @Student_Key  INT,
    @Course_ID    INT,
    @Grade_Value  DECIMAL(5,2),
    @Is_Published BIT = 0
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        UPDATE dbo.GRADES
        SET Grade_Value_Encrypted = EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(@Grade_Value AS NVARCHAR(20))),
            Is_Published          = @Is_Published,
            Date_Entered          = SYSDATETIME()
        WHERE Student_Key = @Student_Key
          AND Course_ID   = @Course_ID;

        IF @@ROWCOUNT = 0
        BEGIN
            INSERT INTO dbo.GRADES (Student_Key, Course_ID, Grade_Value_Encrypted, Is_Published, Classification_Level)
            VALUES (
                @Student_Key,
                @Course_ID,
                EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(@Grade_Value AS NVARCHAR(20))),
                @Is_Published,
                2
            );
        END;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_SaveGradeForAssignedCourse
    @Student_Key  INT,
    @Course_ID    INT,
    @Grade_Value  DECIMAL(5,2),
    @Is_Published BIT = 0
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50002, 'RBAC Violation: Admin or Instructor role required.', 1;

    IF @Clearance < 2
        THROW 50003, 'MLS Violation: Insufficient clearance to edit grades.', 1;

    -- Enforce NWD on Instructor (Clearance 2 <= GRADES Level 2); Admin acts as audited Trusted Subject
    IF @Role <> N'Admin'
        EXEC dbo.usp_EnforceNoWriteDown @Target_Table = N'GRADES', @Silent = 1;
    ELSE
        INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Target_Object, Outcome, Details)
        VALUES (@UserID, N'TRUSTED_SUBJECT_WRITE', N'GRADES', N'ALLOWED', N'Admin saved grade record as Trusted Subject.');

    IF @Role = N'Instructor' AND NOT EXISTS (
        SELECT 1 FROM dbo.COURSE_INSTRUCTOR
        WHERE Instructor_User_ID = @UserID AND Course_ID = @Course_ID AND Classification_Level <= @Clearance
    )
        THROW 50004, 'RBAC Violation: You are not assigned to this course.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.STUDENT_COURSE
        WHERE Student_Key = @Student_Key AND Course_ID = @Course_ID AND Is_Active = 1 AND Classification_Level <= @Clearance
    )
        THROW 50005, 'Validation Error: Student is not enrolled in this course.', 1;

    IF @Grade_Value < 0 OR @Grade_Value > 100 OR @Is_Published IS NULL
        THROW 50006, 'Validation Error: Invalid grade (must be 0-100) or publication status.', 1;

    EXEC dbo.usp_SaveGradeForAssignedCourse_Internal
        @Student_Key  = @Student_Key,
        @Course_ID    = @Course_ID,
        @Grade_Value  = @Grade_Value,
        @Is_Published = @Is_Published;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetInstructorAttendance
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50011, 'RBAC Violation: Admin or Instructor role required.', 1;

    IF @Role = N'Admin'
    BEGIN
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
        INNER JOIN dbo.COURSE  AS C ON A.Course_ID   = C.Course_ID
        INNER JOIN dbo.STUDENT AS S ON A.Student_Key = S.Student_Key
        WHERE A.Classification_Level <= @Clearance
          AND (@Course_ID IS NULL OR A.Course_ID = @Course_ID)
        ORDER BY C.Course_ID, S.Student_Key, A.Date_Recorded DESC;
    END
    ELSE
    BEGIN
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
        INNER JOIN dbo.COURSE_INSTRUCTOR AS CI ON A.Course_ID   = CI.Course_ID
        INNER JOIN dbo.COURSE            AS C  ON A.Course_ID   = C.Course_ID
        INNER JOIN dbo.STUDENT           AS S  ON A.Student_Key = S.Student_Key
        WHERE CI.Instructor_User_ID  = @UserID
          AND CI.Classification_Level <= @Clearance
          AND A.Classification_Level  <= @Clearance
          AND (@Course_ID IS NULL OR A.Course_ID = @Course_ID)
        ORDER BY C.Course_ID, S.Student_Key, A.Date_Recorded DESC;
    END;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_SaveInstructorAttendance
    @Student_Key   INT,
    @Course_ID     INT,
    @Status        BIT,
    @Attendance_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50011, 'RBAC Violation: Admin or Instructor role required.', 1;

    IF @Student_Key IS NULL OR @Course_ID IS NULL OR @Status IS NULL
        THROW 50004, 'Validation Error: Required attendance information is missing.', 1;

    IF @Role = N'Instructor' AND NOT EXISTS (
        SELECT 1 FROM dbo.COURSE_INSTRUCTOR
        WHERE Instructor_User_ID = @UserID
          AND Course_ID = @Course_ID
          AND Classification_Level <= @Clearance
    )
        THROW 50013, 'RBAC Violation: You are not assigned to this course.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.STUDENT_COURSE
        WHERE Student_Key = @Student_Key
          AND Course_ID = @Course_ID
          AND Is_Active = 1
          AND Classification_Level <= @Clearance
    )
        THROW 50006, 'Validation Error: Student is not enrolled in this course.', 1;

    -- Trusted Subject audit entry (Admin/Instructor modifying Confidential attendance per Security Matrix)
    INSERT INTO dbo.SECURITY_AUDIT_LOG (User_ID, Action_Type, Target_Object, Outcome, Details)
    VALUES (@UserID, N'TRUSTED_SUBJECT_WRITE', N'ATTENDANCE', N'ALLOWED',
            CONCAT(@Role, N' modified attendance for Student_Key=', @Student_Key, N', Course_ID=', @Course_ID));

    IF @Attendance_ID IS NULL
    BEGIN
        INSERT INTO dbo.ATTENDANCE (Student_Key, Course_ID, Status, Classification_Level)
        VALUES (@Student_Key, @Course_ID, @Status, 1);

        SELECT CONVERT(INT, SCOPE_IDENTITY()) AS Attendance_ID;
    END
    ELSE
    BEGIN
        UPDATE dbo.ATTENDANCE
        SET Status = @Status
        WHERE Attendance_ID = @Attendance_ID
          AND Student_Key   = @Student_Key
          AND Course_ID     = @Course_ID;

        IF @@ROWCOUNT = 0
            THROW 50007, 'Validation Error: Attendance record not found or access denied.', 1;

        SELECT @Attendance_ID AS Attendance_ID;
    END;
END;
GO

-- =====================================================================
-- 8. Admin User Management (LIST / CREATE / UPDATE_ROLE)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_AdminManageUsers_Internal
    @AdminID        INT,
    @Action         NVARCHAR(20),
    @TargetUsername NVARCHAR(50)  = NULL,
    @Password       NVARCHAR(100) = NULL,
    @NewRole        NVARCHAR(20)  = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    IF @Action = N'LIST'
    BEGIN
        BEGIN TRY
            OPEN SYMMETRIC KEY SRMS_AES_Key
            DECRYPTION BY CERTIFICATE SRMS_Cert;

            SELECT
                User_ID,
                CONVERT(NVARCHAR(50), DecryptByKey(Username_Encrypted)) AS Username,
                Full_Name,
                Email,
                User_Role,
                Clearance_Level,
                Classification_Level,
                Student_Key,
                Instructor_ID
            FROM dbo.USERS
            ORDER BY User_ID;

            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        END TRY
        BEGIN CATCH
            IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
                CLOSE SYMMETRIC KEY SRMS_AES_Key;
            THROW;
        END CATCH;
        RETURN;
    END;

    DECLARE @NewClearance INT = CASE @NewRole
        WHEN N'Admin'      THEN 3
        WHEN N'Instructor' THEN 2
        WHEN N'TA'         THEN 1
        WHEN N'Student'    THEN 1
        WHEN N'Guest'      THEN 0
        ELSE NULL
    END;

    IF @NewClearance IS NULL
        THROW 50021, 'Validation Error: Invalid target role.', 1;

    IF @TargetUsername IS NULL
       OR LEN(@TargetUsername) < 3
       OR PATINDEX(N'%[^A-Za-z0-9_.-]%', @TargetUsername) > 0
        THROW 50026, 'Validation Error: Username must be 3-50 characters using letters, digits, dot, hyphen, or underscore only.', 1;

    DECLARE @NewSqlRole NVARCHAR(30) = CASE WHEN @NewRole = N'Guest' THEN N'GuestRole' ELSE @NewRole END;
    DECLARE @TargetHash VARBINARY(64) = HASHBYTES('SHA2_256', @TargetUsername);

    IF @Action = N'CREATE'
    BEGIN
        IF @Password IS NULL OR LEN(@Password) = 0
            THROW 50022, 'Validation Error: Username and Password are required.', 1;

        IF EXISTS (SELECT 1 FROM dbo.USERS WHERE Username_Hash = @TargetHash)
            THROW 50023, 'Validation Error: Username already exists.', 1;

        DECLARE @NewStudentKey INT = NULL;
        DECLARE @NewInstructorID INT = NULL;

        BEGIN TRANSACTION;
        BEGIN TRY
            OPEN SYMMETRIC KEY SRMS_AES_Key
            DECRYPTION BY CERTIFICATE SRMS_Cert;

            IF @NewRole = N'Student'
            BEGIN
                DECLARE @NextStudNum NVARCHAR(20) = CAST(1001 + (SELECT COUNT(*) FROM dbo.STUDENT) AS NVARCHAR(20));

                EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 1, @read_only = 0;

                INSERT INTO dbo.STUDENT (Student_Number_Encrypted, Full_Name, Email, Phone_Encrypted, DOB, Department, Clearance_Level, Classification_Level)
                VALUES (
                    EncryptByKey(Key_GUID(N'SRMS_AES_Key'), @NextStudNum),
                    @TargetUsername,
                    @TargetUsername + N'@srms.edu',
                    NULL,
                    '2005-01-01',
                    N'General',
                    1,
                    1
                );
                SET @NewStudentKey = CONVERT(INT, SCOPE_IDENTITY());

                EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 0, @read_only = 0;
            END
            ELSE IF @NewRole = N'Instructor'
            BEGIN
                SET @NewInstructorID = ISNULL((SELECT MAX(Instructor_ID) FROM dbo.INSTRUCTOR), 200) + 1;

                INSERT INTO dbo.INSTRUCTOR (Instructor_ID, Full_Name, Email, Clearance_Level, Classification_Level)
                VALUES (@NewInstructorID, @TargetUsername, @TargetUsername + N'@srms.edu', 2, 1);
            END;

            INSERT INTO dbo.USERS (
                Username_Encrypted, Username_Hash, Password_Encrypted, Password_Hash,
                Full_Name, Email, User_Role, Clearance_Level, Classification_Level, Student_Key, Instructor_ID
            )
            VALUES (
                EncryptByKey(Key_GUID(N'SRMS_AES_Key'), @TargetUsername),
                @TargetHash,
                EncryptByKey(Key_GUID(N'SRMS_AES_Key'), @Password),
                HASHBYTES('SHA2_256', @Password),
                @TargetUsername,
                @TargetUsername + N'@srms.edu',
                @NewRole,
                @NewClearance,
                3,
                @NewStudentKey,
                @NewInstructorID
            );

            CLOSE SYMMETRIC KEY SRMS_AES_Key;

            IF DATABASE_PRINCIPAL_ID(@TargetUsername) IS NULL
            BEGIN
                DECLARE @SqlCreateUser NVARCHAR(MAX) = N'CREATE USER ' + QUOTENAME(@TargetUsername) + N' WITHOUT LOGIN;';
                EXEC sp_executesql @SqlCreateUser;
            END;

            DECLARE @SqlAddRole NVARCHAR(MAX) = N'ALTER ROLE ' + QUOTENAME(@NewSqlRole) + N' ADD MEMBER ' + QUOTENAME(@TargetUsername) + N';';
            EXEC sp_executesql @SqlAddRole;

            COMMIT TRANSACTION;
        END TRY
        BEGIN CATCH
            EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 0, @read_only = 0;
            IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
                CLOSE SYMMETRIC KEY SRMS_AES_Key;
            IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
            THROW;
        END CATCH;
    END
    ELSE IF @Action = N'UPDATE_ROLE'
    BEGIN
        DECLARE @OldRole NVARCHAR(20), @CurrStudKey INT, @CurrInstID INT, @UserFullName NVARCHAR(100);
        SELECT
            @OldRole      = User_Role,
            @CurrStudKey  = Student_Key,
            @CurrInstID   = Instructor_ID,
            @UserFullName = Full_Name
        FROM dbo.USERS
        WHERE Username_Hash = @TargetHash;

        IF @OldRole IS NULL
            THROW 50024, 'Validation Error: Target user not found.', 1;

        BEGIN TRANSACTION;
        BEGIN TRY
            IF @NewRole = N'Instructor'
            BEGIN
                IF @CurrInstID IS NULL
                BEGIN
                    SET @CurrInstID = ISNULL((SELECT MAX(Instructor_ID) FROM dbo.INSTRUCTOR), 200) + 1;
                    DECLARE @InstName NVARCHAR(100) = COALESCE(
                        @UserFullName,
                        (SELECT Full_Name FROM dbo.STUDENT WHERE Student_Key = @CurrStudKey),
                        @TargetUsername
                    );

                    INSERT INTO dbo.INSTRUCTOR (Instructor_ID, Full_Name, Email, Clearance_Level, Classification_Level)
                    VALUES (@CurrInstID, @InstName, @TargetUsername + N'_inst' + CAST(@CurrInstID AS NVARCHAR(10)) + N'@srms.edu', 2, 1);
                END;

                UPDATE dbo.USERS
                SET User_Role       = N'Instructor',
                    Clearance_Level = 2,
                    Student_Key     = NULL,
                    Instructor_ID   = @CurrInstID
                WHERE Username_Hash = @TargetHash;
            END
            ELSE IF @NewRole = N'Student'
            BEGIN
                IF @CurrStudKey IS NULL
                BEGIN
                    OPEN SYMMETRIC KEY SRMS_AES_Key
                    DECRYPTION BY CERTIFICATE SRMS_Cert;

                    DECLARE @GenNum NVARCHAR(20) = CAST(1001 + (SELECT COUNT(*) FROM dbo.STUDENT) AS NVARCHAR(20));

                    EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 1, @read_only = 0;

                    INSERT INTO dbo.STUDENT (Student_Number_Encrypted, Full_Name, Email, Phone_Encrypted, DOB, Department, Clearance_Level, Classification_Level)
                    VALUES (
                        EncryptByKey(Key_GUID(N'SRMS_AES_Key'), @GenNum),
                        COALESCE(@UserFullName, @TargetUsername),
                        @TargetUsername + N'_stud' + @GenNum + N'@srms.edu',
                        NULL,
                        '2005-01-01',
                        N'General',
                        1,
                        1
                    );
                    SET @CurrStudKey = CONVERT(INT, SCOPE_IDENTITY());

                    EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 0, @read_only = 0;

                    CLOSE SYMMETRIC KEY SRMS_AES_Key;
                END;

                UPDATE dbo.USERS
                SET User_Role       = N'Student',
                    Clearance_Level = 1,
                    Student_Key     = @CurrStudKey,
                    Instructor_ID   = NULL
                WHERE Username_Hash = @TargetHash;
            END
            ELSE
            BEGIN
                UPDATE dbo.USERS
                SET User_Role       = @NewRole,
                    Clearance_Level = @NewClearance,
                    Student_Key     = NULL,
                    Instructor_ID   = NULL
                WHERE Username_Hash = @TargetHash;
            END;

            IF DATABASE_PRINCIPAL_ID(@TargetUsername) IS NOT NULL
            BEGIN
                DECLARE @OldSqlRole NVARCHAR(30) = CASE WHEN @OldRole = N'Guest' THEN N'GuestRole' ELSE @OldRole END;

                IF IS_ROLEMEMBER(@OldSqlRole, @TargetUsername) = 1
                BEGIN
                    DECLARE @SqlDropOld NVARCHAR(MAX) = N'ALTER ROLE ' + QUOTENAME(@OldSqlRole) + N' DROP MEMBER ' + QUOTENAME(@TargetUsername) + N';';
                    EXEC sp_executesql @SqlDropOld;
                END;

                DECLARE @SqlAddNew NVARCHAR(MAX) = N'ALTER ROLE ' + QUOTENAME(@NewSqlRole) + N' ADD MEMBER ' + QUOTENAME(@TargetUsername) + N';';
                EXEC sp_executesql @SqlAddNew;
            END;

            COMMIT TRANSACTION;
        END TRY
        BEGIN CATCH
            EXEC sys.sp_set_session_context @key = N'Trusted_Subject_Op', @value = 0, @read_only = 0;
            IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
                CLOSE SYMMETRIC KEY SRMS_AES_Key;
            IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
            THROW;
        END CATCH;
    END
    ELSE
        THROW 50025, 'Validation Error: Action must be LIST, CREATE, or UPDATE_ROLE.', 1;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_AdminManageUsers
    @Action         NVARCHAR(20),
    @TargetUsername NVARCHAR(50)  = NULL,
    @Password       NVARCHAR(100) = NULL,
    @NewRole        NVARCHAR(20)  = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @AdminID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @AdminRole NVARCHAR(20);

    IF @AdminID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @AdminRole = User_Role
    FROM dbo.USERS
    WHERE User_ID = @AdminID;

    IF @AdminRole IS NULL OR @AdminRole <> N'Admin'
        THROW 50020, 'RBAC Violation: Only Admin can manage users.', 1;

    -- Enforce No Write Down only on write actions (CREATE / UPDATE_ROLE)
    IF @Action IN (N'CREATE', N'UPDATE_ROLE')
        EXEC dbo.usp_EnforceNoWriteDown @Target_Table = N'USERS', @Silent = 1;

    EXEC dbo.usp_AdminManageUsers_Internal
        @AdminID        = @AdminID,
        @Action         = @Action,
        @TargetUsername = @TargetUsername,
        @Password       = @Password,
        @NewRole        = @NewRole;
END;
GO

-- =====================================================================
-- 9. Inference Control Procedures (Query Set Size >= 3)
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_GetCourseStats
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50030, 'RBAC Violation: Guests are not allowed to view statistics.', 1;

    IF @Course_ID IS NOT NULL
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM dbo.COURSE WHERE Course_ID = @Course_ID)
            THROW 50031, 'Validation Error: Course not found.', 1;

        IF (SELECT COUNT(*) FROM dbo.STUDENT_COURSE WHERE Course_ID = @Course_ID AND Is_Active = 1) < 3
            THROW 50032, 'Inference Control Violation: Query set size is less than 3, aggregate result blocked.', 1;
    END;

    SELECT Course_ID, Course_Name, Student_Count, Attendance_Records, Attendance_Rate_Pct
    FROM dbo.vw_Restricted_CourseStats
    WHERE (@Course_ID IS NULL OR Course_ID = @Course_ID)
    ORDER BY Course_ID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetDepartmentStats
    @Department NVARCHAR(50) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role = N'Guest'
        THROW 50030, 'RBAC Violation: Guests are not allowed to view statistics.', 1;

    IF @Department IS NOT NULL
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM dbo.STUDENT WHERE Department = @Department)
            THROW 50033, 'Validation Error: Department not found.', 1;

        IF (SELECT COUNT(*) FROM dbo.STUDENT WHERE Department = @Department) < 3
            THROW 50034, 'Inference Control Violation: Query set size is less than 3, aggregate result blocked.', 1;
    END;

    SELECT Department, Student_Count, Attendance_Records, Attendance_Rate_Pct
    FROM dbo.vw_Restricted_DepartmentStats
    WHERE (@Department IS NULL OR Department = @Department)
    ORDER BY Department;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetCourseGradeStatistics_Internal
    @VerifiedUserID INT,
    @Role           NVARCHAR(20),
    @Course_ID      INT = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    IF @Course_ID IS NOT NULL
    BEGIN
        IF @Role = N'Instructor' AND NOT EXISTS (
            SELECT 1 FROM dbo.COURSE_INSTRUCTOR
            WHERE Instructor_User_ID = @VerifiedUserID AND Course_ID = @Course_ID
        )
            THROW 50036, 'RBAC Violation: You are not assigned to this course.', 1;

        DECLARE @GroupSize INT;
        SELECT @GroupSize = COUNT(DISTINCT Student_Key)
        FROM dbo.GRADES
        WHERE Course_ID = @Course_ID;

        IF @GroupSize < 3
            THROW 50035, 'Inference Control Violation: Minimum group size (3) not met for grade statistics.', 1;
    END;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            C.Course_ID,
            C.Course_Name,
            COUNT(DISTINCT G.Student_Key) AS Student_Count,
            CAST(
                AVG(CONVERT(DECIMAL(5,2), CONVERT(NVARCHAR(20), DecryptByKey(G.Grade_Value_Encrypted))))
            AS DECIMAL(5,2)) AS Average_Grade
        FROM dbo.GRADES AS G
        INNER JOIN dbo.COURSE AS C ON G.Course_ID = C.Course_ID
        WHERE (@Course_ID IS NULL OR G.Course_ID = @Course_ID)
          AND (
                @Role = N'Admin'
             OR EXISTS (
                    SELECT 1 FROM dbo.COURSE_INSTRUCTOR AS CI
                    WHERE CI.Instructor_User_ID = @VerifiedUserID AND CI.Course_ID = G.Course_ID
                )
          )
        GROUP BY C.Course_ID, C.Course_Name
        HAVING COUNT(DISTINCT G.Student_Key) >= 3
        ORDER BY C.Course_ID;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

-- Strictly restricted to Admin & Instructor (enforces "TA: No access to grades")
CREATE OR ALTER PROCEDURE dbo.usp_GetCourseGradeStatistics
    @Course_ID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20), @Clearance INT;

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role, @Clearance = Clearance_Level
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50030, 'RBAC Violation: Only Admin and Instructor can view grade statistics.', 1;

    IF @Clearance < 2
        THROW 50003, 'MLS No Read Up (NRU) Violation: Secret clearance level (2) required for grade statistics.', 1;

    EXEC dbo.usp_GetCourseGradeStatistics_Internal
        @VerifiedUserID = @UserID,
        @Role           = @Role,
        @Course_ID      = @Course_ID;
END;
GO

-- =====================================================================
-- 10. Part B — Role Upgrade Request Workflow
-- =====================================================================

CREATE OR ALTER PROCEDURE dbo.usp_SubmitRoleRequest
    @Requested_Role NVARCHAR(20),
    @Reason         NVARCHAR(500),
    @Comments       NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @UsernameEnc VARBINARY(256), @CurrentRole NVARCHAR(20);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @UsernameEnc = Username_Encrypted, @CurrentRole = User_Role
    FROM dbo.USERS
    WHERE User_ID = @UserID;

    IF @CurrentRole IS NULL OR @CurrentRole NOT IN (N'Student', N'TA')
        THROW 50050, 'RBAC Violation: Only Student and TA users can submit role upgrade requests.', 1;

    IF @Requested_Role IS NULL OR dbo.fn_RoleRank(@Requested_Role) < 0
        THROW 50052, 'Validation Error: Invalid requested role.', 1;

    IF @Requested_Role = N'Admin'
        THROW 50051, 'Validation Error: Direct self-service upgrade requests to Admin are not permitted.', 1;

    IF dbo.fn_RoleRank(@Requested_Role) <= dbo.fn_RoleRank(@CurrentRole)
        THROW 50053, 'Validation Error: Requested role must be higher than your current role.', 1;

    IF @Reason IS NULL OR LEN(LTRIM(RTRIM(@Reason))) = 0
        THROW 50054, 'Validation Error: Reason/justification is required.', 1;

    IF EXISTS (SELECT 1 FROM dbo.ROLE_REQUESTS WHERE User_ID = @UserID AND Status = N'Pending')
        THROW 50055, 'Validation Error: You already have a pending role request.', 1;

    INSERT INTO dbo.ROLE_REQUESTS (User_ID, Username_Encrypted, [Current_Role], Requested_Role, Reason, Comments, Status, Classification_Level)
    VALUES (@UserID, @UsernameEnc, @CurrentRole, @Requested_Role, LTRIM(RTRIM(@Reason)), @Comments, N'Pending', 3);

    SELECT CONVERT(INT, SCOPE_IDENTITY()) AS Request_ID, N'Pending' AS Status;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetMyRoleRequests
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @Role NVARCHAR(20);

    IF @UserID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @Role = User_Role FROM dbo.USERS WHERE User_ID = @UserID;

    IF @Role IS NULL OR @Role NOT IN (N'Student', N'TA')
        THROW 50050, 'RBAC Violation: Only Student and TA users can view their upgrade requests.', 1;

    SELECT
        Request_ID,
        [Current_Role],
        Requested_Role,
        Reason,
        Comments,
        Date_Submitted,
        Status,
        Reviewed_At
    FROM dbo.ROLE_REQUESTS
    WHERE User_ID = @UserID
    ORDER BY Date_Submitted DESC, Request_ID DESC;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Admin_GetPendingRoleRequests_Internal
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            Request_ID,
            CONVERT(NVARCHAR(50), DecryptByKey(Username_Encrypted)) AS Username,
            [Current_Role],
            Requested_Role,
            Reason,
            Comments,
            Date_Submitted,
            Status
        FROM dbo.ROLE_REQUESTS
        WHERE Status = N'Pending'
        ORDER BY Date_Submitted, Request_ID;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Admin_GetPendingRoleRequests
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @AdminID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @AdminRole NVARCHAR(20);

    IF @AdminID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @AdminRole = User_Role FROM dbo.USERS WHERE User_ID = @AdminID;

    IF @AdminRole IS NULL OR @AdminRole <> N'Admin'
        THROW 50056, 'RBAC Violation: Only Admin can view pending role requests.', 1;

    EXEC dbo.usp_Admin_GetPendingRoleRequests_Internal;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Admin_ReviewRoleRequest_Internal
    @AdminID    INT,
    @Request_ID INT,
    @Decision   NVARCHAR(10)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @TargetUserID INT, @TargetUsername NVARCHAR(50), @ReqRole NVARCHAR(20), @ReqStatus NVARCHAR(20), @ActualRole NVARCHAR(20);

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_AES_Key
        DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            @TargetUserID   = User_ID,
            @TargetUsername = CONVERT(NVARCHAR(50), DecryptByKey(Username_Encrypted)),
            @ReqRole        = Requested_Role,
            @ReqStatus      = Status
        FROM dbo.ROLE_REQUESTS
        WHERE Request_ID = @Request_ID;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;

    IF @ReqStatus IS NULL
        THROW 50058, 'Validation Error: Request not found.', 1;

    IF @ReqStatus <> N'Pending'
        THROW 50059, 'Validation Error: Request has already been reviewed.', 1;

    IF @Decision = N'Approve'
    BEGIN
        SELECT @ActualRole = User_Role FROM dbo.USERS WHERE User_ID = @TargetUserID;

        IF @ActualRole IS NULL
            THROW 50060, 'Validation Error: Target user not found.', 1;

        IF dbo.fn_RoleRank(@ReqRole) <= dbo.fn_RoleRank(@ActualRole)
            THROW 50061, 'Validation Error: Request is outdated.', 1;
    END;

    BEGIN TRANSACTION;
    BEGIN TRY
        IF @Decision = N'Approve'
        BEGIN
            EXEC dbo.usp_AdminManageUsers_Internal
                @AdminID        = @AdminID,
                @Action         = N'UPDATE_ROLE',
                @TargetUsername = @TargetUsername,
                @NewRole        = @ReqRole;
        END;

        UPDATE dbo.ROLE_REQUESTS
        SET Status              = CASE WHEN @Decision = N'Approve' THEN N'Approved' ELSE N'Denied' END,
            Reviewed_By_User_ID = @AdminID,
            Reviewed_At         = SYSDATETIME()
        WHERE Request_ID = @Request_ID
          AND Status     = N'Pending';

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;

    SELECT Request_ID, @TargetUsername AS Username, [Current_Role], Requested_Role, Status, Reviewed_At
    FROM dbo.ROLE_REQUESTS
    WHERE Request_ID = @Request_ID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_Admin_ReviewRoleRequest
    @Request_ID INT,
    @Decision   NVARCHAR(10)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @AdminID INT = dbo.fn_GetVerifiedUserID();
    DECLARE @AdminRole NVARCHAR(20);

    IF @AdminID IS NULL
        THROW 50001, 'Authentication Error: Valid user session not found.', 1;

    SELECT @AdminRole = User_Role FROM dbo.USERS WHERE User_ID = @AdminID;

    IF @AdminRole IS NULL OR @AdminRole <> N'Admin'
        THROW 50056, 'RBAC Violation: Only Admin can review role requests.', 1;

    IF @Decision IS NULL OR @Decision NOT IN (N'Approve', N'Deny')
        THROW 50057, 'Validation Error: Decision must be Approve or Deny.', 1;

    EXEC dbo.usp_Admin_ReviewRoleRequest_Internal
        @AdminID    = @AdminID,
        @Request_ID = @Request_ID,
        @Decision   = @Decision;
END;
GO
