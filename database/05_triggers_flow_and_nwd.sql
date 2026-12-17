-- =====================================================================
-- 05_triggers_flow_and_nwd.sql
-- Database-level enforcement triggers for:
--   1. MLS No Write Down (NWD) on lower-classified tables
--   2. Flow Control (Prevent Downflow / Declassification) on ALL classified tables
-- =====================================================================

USE SRMS;
GO

-- =====================================================================
-- 1. MLS No Write Down (NWD) Triggers
-- =====================================================================

-- Block higher-clearance users (Clearance > 0) from writing into COURSE (Unclassified = 0)
CREATE OR ALTER TRIGGER dbo.trg_COURSE_NoWriteDown
ON dbo.COURSE
AFTER INSERT, UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 RETURN;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    IF @UserID IS NULL RETURN;

    DECLARE @Clearance INT;
    SELECT @Clearance = Clearance_Level FROM dbo.USERS WHERE User_ID = @UserID;

    IF EXISTS (SELECT 1 FROM inserted WHERE Classification_Level < @Clearance)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50072, 'MLS No Write Down (NWD) Violation: Higher-clearance user cannot write into COURSE (Unclassified).', 1;
    END;
END;
GO

-- Block higher-clearance users (e.g., Instructor Clearance = 2) from writing down into STUDENT (Confidential = 1).
-- Allows explicit Admin Trusted Subject operations only when SESSION_CONTEXT('Trusted_Subject_Op') = 1.
CREATE OR ALTER TRIGGER dbo.trg_STUDENT_NoWriteDown
ON dbo.STUDENT
AFTER INSERT, UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 RETURN;

    DECLARE @UserID INT = dbo.fn_GetVerifiedUserID();
    IF @UserID IS NULL RETURN;

    DECLARE @Clearance INT, @Role NVARCHAR(20);
    SELECT @Clearance = Clearance_Level, @Role = User_Role FROM dbo.USERS WHERE User_ID = @UserID;

    DECLARE @TrustedOp BIT = TRY_CONVERT(BIT, SESSION_CONTEXT(N'Trusted_Subject_Op'));
    IF @Role = N'Admin' AND @TrustedOp = 1
        RETURN;

    IF EXISTS (SELECT 1 FROM inserted WHERE Classification_Level < @Clearance)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50076, 'MLS No Write Down (NWD) Violation: Higher-clearance user cannot write into STUDENT (Confidential).', 1;
    END;
END;
GO

-- =====================================================================
-- 2. Flow Control — Prevent Downflow / Declassification Triggers
--    Covers every classified table (Confidential, Secret, Top Secret)
-- =====================================================================

CREATE OR ALTER TRIGGER dbo.trg_GRADES_PreventDownflow
ON dbo.GRADES
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Grade_ID = d.Grade_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50073, 'Flow Control Violation: Downflow from Secret (GRADES) to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_ATTENDANCE_PreventDownflow
ON dbo.ATTENDANCE
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Attendance_ID = d.Attendance_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50074, 'Flow Control Violation: Downflow from ATTENDANCE to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_ROLE_REQUESTS_PreventDownflow
ON dbo.ROLE_REQUESTS
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Request_ID = d.Request_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50075, 'Flow Control Violation: Downflow from Top Secret (ROLE_REQUESTS) to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_USERS_PreventDownflow
ON dbo.USERS
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.User_ID = d.User_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50077, 'Flow Control Violation: Downflow from Top Secret (USERS) to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_SECURITY_AUDIT_LOG_PreventDownflow
ON dbo.SECURITY_AUDIT_LOG
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Audit_ID = d.Audit_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50078, 'Flow Control Violation: Downflow from Top Secret (SECURITY_AUDIT_LOG) to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_STUDENT_PreventDownflow
ON dbo.STUDENT
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Student_Key = d.Student_Key
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50079, 'Flow Control Violation: Downflow from Confidential (STUDENT) to lower classification is blocked.', 1;
    END;
END;
GO

CREATE OR ALTER TRIGGER dbo.trg_INSTRUCTOR_PreventDownflow
ON dbo.INSTRUCTOR
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF @@ROWCOUNT = 0 OR NOT UPDATE(Classification_Level) RETURN;

    IF EXISTS (
        SELECT 1 FROM inserted AS i
        INNER JOIN deleted AS d ON i.Instructor_ID = d.Instructor_ID
        WHERE i.Classification_Level < d.Classification_Level
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50080, 'Flow Control Violation: Downflow from Confidential (INSTRUCTOR) to lower classification is blocked.', 1;
    END;
END;
GO
