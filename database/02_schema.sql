-- =====================================================================
-- 02_schema.sql
-- Core SRMS relational schema with MLS classification/clearance levels:
--   0 = Unclassified (Public)
--   1 = Confidential
--   2 = Secret
--   3 = Top Secret
-- =====================================================================

USE SRMS;
GO

-- 1. STUDENT (Object Classification: Confidential = 1)
--    Surrogate Student_Key preserves FK integrity while Student_Number_Encrypted
--    and Phone_Encrypted store AES-256 encrypted values at rest.
CREATE TABLE dbo.STUDENT (
    Student_Key               INT IDENTITY(1,1) PRIMARY KEY,
    Student_Number_Encrypted  VARBINARY(256) NOT NULL,
    Full_Name                 NVARCHAR(100)  NOT NULL,
    Email                     NVARCHAR(100)  NOT NULL UNIQUE,
    Phone_Encrypted           VARBINARY(256) NULL,
    DOB                       DATE           NOT NULL,
    Department                NVARCHAR(50)   NOT NULL,
    Clearance_Level           INT            NOT NULL DEFAULT 1,
    Classification_Level      TINYINT        NOT NULL DEFAULT 1,
    CONSTRAINT CK_STUDENT_Clearance      CHECK (Clearance_Level IN (0, 1, 2, 3)),
    CONSTRAINT CK_STUDENT_Classification CHECK (Classification_Level IN (0, 1, 2, 3))
);
GO

-- 2. INSTRUCTOR (Subject Clearance: Secret = 2 | Object Classification: Confidential = 1)
CREATE TABLE dbo.INSTRUCTOR (
    Instructor_ID        INT           PRIMARY KEY,
    Full_Name            NVARCHAR(100) NOT NULL,
    Email                NVARCHAR(100) NOT NULL UNIQUE,
    Clearance_Level      INT           NOT NULL DEFAULT 2,
    Classification_Level TINYINT       NOT NULL DEFAULT 1,
    CONSTRAINT CK_INSTRUCTOR_Clearance      CHECK (Clearance_Level IN (0, 1, 2, 3)),
    CONSTRAINT CK_INSTRUCTOR_Classification CHECK (Classification_Level IN (0, 1, 2, 3))
);
GO

-- 3. USERS (Authentication Table | Object Classification: Top Secret = 3)
--    Username & Password are encrypted at rest with AES-256 (Section 4.5)
--    and hashed with SHA2_256 for indexed lookup & secure login (Section 5.1).
CREATE TABLE dbo.USERS (
    User_ID              INT IDENTITY(1,1) PRIMARY KEY,
    Username_Encrypted   VARBINARY(256) NOT NULL,
    Username_Hash        VARBINARY(64)  NOT NULL UNIQUE,
    Password_Encrypted   VARBINARY(256) NOT NULL,
    Password_Hash        VARBINARY(64)  NOT NULL,
    Full_Name            NVARCHAR(100)  NULL,
    Email                NVARCHAR(100)  NULL,
    User_Role            NVARCHAR(20)   NOT NULL,
    Clearance_Level      INT            NOT NULL,
    Classification_Level TINYINT        NOT NULL DEFAULT 3,
    Student_Key          INT            NULL,
    Instructor_ID        INT            NULL,
    CONSTRAINT CK_USERS_Role           CHECK (User_Role IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest')),
    CONSTRAINT CK_USERS_Clearance      CHECK (Clearance_Level IN (0, 1, 2, 3)),
    CONSTRAINT CK_USERS_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT CK_USERS_Role_Clearance CHECK (
        (User_Role = N'Guest'      AND Clearance_Level = 0) OR
        (User_Role = N'Student'    AND Clearance_Level = 1) OR
        (User_Role = N'TA'         AND Clearance_Level = 1) OR
        (User_Role = N'Instructor' AND Clearance_Level = 2) OR
        (User_Role = N'Admin'      AND Clearance_Level = 3)
    ),
    CONSTRAINT FK_USERS_STUDENT    FOREIGN KEY (Student_Key)   REFERENCES dbo.STUDENT(Student_Key),
    CONSTRAINT FK_USERS_INSTRUCTOR FOREIGN KEY (Instructor_ID) REFERENCES dbo.INSTRUCTOR(Instructor_ID),
    CONSTRAINT CK_USERS_Entity CHECK (
        (User_Role = N'Student'    AND Student_Key IS NOT NULL AND Instructor_ID IS NULL) OR
        (User_Role = N'Instructor' AND Instructor_ID IS NOT NULL AND Student_Key IS NULL) OR
        (User_Role IN (N'Admin', N'TA', N'Guest') AND Student_Key IS NULL AND Instructor_ID IS NULL)
    )
);
GO

CREATE UNIQUE INDEX UX_USERS_Student
ON dbo.USERS(Student_Key)
WHERE Student_Key IS NOT NULL;
GO

CREATE UNIQUE INDEX UX_USERS_Instructor
ON dbo.USERS(Instructor_ID)
WHERE Instructor_ID IS NOT NULL;
GO

-- 4. COURSE (Object Classification: Unclassified = 0)
CREATE TABLE dbo.COURSE (
    Course_ID            INT           PRIMARY KEY,
    Course_Name          NVARCHAR(100) NOT NULL,
    Description          NVARCHAR(MAX) NULL,
    Public_Info          NVARCHAR(MAX) NULL,
    Classification_Level TINYINT       NOT NULL DEFAULT 0,
    CONSTRAINT CK_COURSE_Classification CHECK (Classification_Level IN (0, 1, 2, 3))
);
GO

-- 5. Course Assignment & Enrollment Bridge Tables (Confidential = 1)
CREATE TABLE dbo.STUDENT_COURSE (
    Student_Key          INT          NOT NULL,
    Course_ID            INT          NOT NULL,
    Enrollment_Date      DATETIME2(0) NOT NULL DEFAULT SYSDATETIME(),
    Is_Active            BIT          NOT NULL DEFAULT 1,
    Classification_Level TINYINT      NOT NULL DEFAULT 1,
    CONSTRAINT PK_STUDENT_COURSE   PRIMARY KEY (Student_Key, Course_ID),
    CONSTRAINT CK_SC_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_SC_STUDENT       FOREIGN KEY (Student_Key) REFERENCES dbo.STUDENT(Student_Key),
    CONSTRAINT FK_SC_COURSE        FOREIGN KEY (Course_ID)   REFERENCES dbo.COURSE(Course_ID)
);
GO

CREATE TABLE dbo.COURSE_TA (
    TA_User_ID           INT          NOT NULL,
    Course_ID            INT          NOT NULL,
    Assigned_Date        DATETIME2(0) NOT NULL DEFAULT SYSDATETIME(),
    Classification_Level TINYINT      NOT NULL DEFAULT 1,
    CONSTRAINT PK_COURSE_TA         PRIMARY KEY (TA_User_ID, Course_ID),
    CONSTRAINT CK_CTA_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_CTA_USER          FOREIGN KEY (TA_User_ID) REFERENCES dbo.USERS(User_ID),
    CONSTRAINT FK_CTA_COURSE        FOREIGN KEY (Course_ID)  REFERENCES dbo.COURSE(Course_ID)
);
GO

CREATE TABLE dbo.COURSE_INSTRUCTOR (
    Instructor_User_ID   INT          NOT NULL,
    Course_ID            INT          NOT NULL,
    Assigned_Date        DATETIME2(0) NOT NULL DEFAULT SYSDATETIME(),
    Classification_Level TINYINT      NOT NULL DEFAULT 1,
    CONSTRAINT PK_COURSE_INSTRUCTOR PRIMARY KEY (Instructor_User_ID, Course_ID),
    CONSTRAINT CK_CI_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_CI_USER           FOREIGN KEY (Instructor_User_ID) REFERENCES dbo.USERS(User_ID),
    CONSTRAINT FK_CI_COURSE         FOREIGN KEY (Course_ID)          REFERENCES dbo.COURSE(Course_ID)
);
GO

-- 6. GRADES (Object Classification: Secret = 2)
CREATE TABLE dbo.GRADES (
    Grade_ID              INT IDENTITY(1,1) PRIMARY KEY,
    Student_Key           INT            NOT NULL,
    Course_ID             INT            NOT NULL,
    Grade_Value_Encrypted VARBINARY(256) NOT NULL,
    Date_Entered          DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    Is_Published          BIT            NOT NULL DEFAULT 0,
    Classification_Level  TINYINT        NOT NULL DEFAULT 2,
    CONSTRAINT UQ_GRADES_Student_Course UNIQUE (Student_Key, Course_ID),
    CONSTRAINT CK_GRADES_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_GRADES_STUDENT        FOREIGN KEY (Student_Key) REFERENCES dbo.STUDENT(Student_Key),
    CONSTRAINT FK_GRADES_COURSE         FOREIGN KEY (Course_ID)   REFERENCES dbo.COURSE(Course_ID)
);
GO

-- 7. ATTENDANCE (Object Classification: Confidential = 1)
--    Set to Confidential (1) so Student and TA (Clearance 1) can read/manage attendance
--    without violating Bell-LaPadula No Read Up. Instructor/Admin edits are audited as
--    Trusted Subject operations.
CREATE TABLE dbo.ATTENDANCE (
    Attendance_ID        INT IDENTITY(1,1) PRIMARY KEY,
    Student_Key          INT          NOT NULL,
    Course_ID            INT          NOT NULL,
    Status               BIT          NOT NULL,
    Date_Recorded        DATETIME2(0) NOT NULL DEFAULT SYSDATETIME(),
    Classification_Level TINYINT      NOT NULL DEFAULT 1,
    CONSTRAINT CK_ATTENDANCE_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_ATTENDANCE_STUDENT        FOREIGN KEY (Student_Key) REFERENCES dbo.STUDENT(Student_Key),
    CONSTRAINT FK_ATTENDANCE_COURSE         FOREIGN KEY (Course_ID)   REFERENCES dbo.COURSE(Course_ID)
);
GO

-- 8. ROLE_REQUESTS — Part B Role Upgrade Workflow (Top Secret = 3)
CREATE TABLE dbo.ROLE_REQUESTS (
    Request_ID           INT IDENTITY(1,1) PRIMARY KEY,
    User_ID              INT            NOT NULL,
    Username_Encrypted   VARBINARY(256) NOT NULL,
    [Current_Role]       NVARCHAR(20)   NOT NULL,
    Requested_Role       NVARCHAR(20)   NOT NULL,
    Reason               NVARCHAR(500)  NOT NULL,
    Comments             NVARCHAR(500)  NULL,
    Date_Submitted       DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    Status               NVARCHAR(20)   NOT NULL DEFAULT N'Pending',
    Reviewed_By_User_ID  INT            NULL,
    Reviewed_At          DATETIME2(0)   NULL,
    Classification_Level TINYINT        NOT NULL DEFAULT 3,
    CONSTRAINT CK_RR_RequestedRole  CHECK (Requested_Role IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest')),
    CONSTRAINT CK_RR_Status         CHECK (Status IN (N'Pending', N'Approved', N'Denied')),
    CONSTRAINT CK_RR_Classification CHECK (Classification_Level IN (0, 1, 2, 3)),
    CONSTRAINT FK_RR_USER           FOREIGN KEY (User_ID)             REFERENCES dbo.USERS(User_ID),
    CONSTRAINT FK_RR_REVIEWER       FOREIGN KEY (Reviewed_By_User_ID) REFERENCES dbo.USERS(User_ID)
);
GO

-- 9. SECURITY_AUDIT_LOG — Flow Control, NWD & Trusted Subject Audit Trail (Top Secret = 3)
CREATE TABLE dbo.SECURITY_AUDIT_LOG (
    Audit_ID             INT IDENTITY(1,1) PRIMARY KEY,
    User_ID              INT           NULL,
    Action_Type          NVARCHAR(50)  NOT NULL,
    Source_Object        NVARCHAR(128) NULL,
    Target_Object        NVARCHAR(128) NULL,
    Outcome              NVARCHAR(20)  NOT NULL,
    Details              NVARCHAR(500) NOT NULL,
    Logged_At            DATETIME2(0)  NOT NULL DEFAULT SYSDATETIME(),
    Classification_Level TINYINT       NOT NULL DEFAULT 3,
    CONSTRAINT CK_AUDIT_Classification CHECK (Classification_Level IN (0, 1, 2, 3))
);
GO
