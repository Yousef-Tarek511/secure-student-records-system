-- =====================================================================
-- 03_seed_data.sql
-- Populates SRMS with AES-256 encrypted demo data designed to test all
-- 5 security models and Part B:
--   - Course 101 has 4 students (>= 3 -> Inference Control ALLOWS)
--   - Course 102 has 2 students (<  3 -> Inference Control BLOCKS)
--   - Data Science dept has 3 students (>= 3 -> ALLOWS)
--   - Cyber Security dept has 1 student (< 3 -> BLOCKS)
-- =====================================================================

USE SRMS;
GO

OPEN SYMMETRIC KEY SRMS_AES_Key
DECRYPTION BY CERTIFICATE SRMS_Cert;

INSERT INTO dbo.STUDENT (Student_Number_Encrypted, Full_Name, Email, Phone_Encrypted, DOB, Department, Clearance_Level, Classification_Level)
VALUES
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'1001' AS NVARCHAR(20))), N'Omar Khaled',   N'omar.khaled@srms.edu',   EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'01011112222' AS NVARCHAR(20))), '2005-03-15', N'Data Science',   1, 1),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'1002' AS NVARCHAR(20))), N'Salma Tarek',   N'salma.tarek@srms.edu',   EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'01033334444' AS NVARCHAR(20))), '2005-07-22', N'Data Science',   1, 1),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'1003' AS NVARCHAR(20))), N'Youssef Samir', N'youssef.samir@srms.edu', EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'01055556666' AS NVARCHAR(20))), '2006-01-10', N'Data Science',   1, 1),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'1004' AS NVARCHAR(20))), N'Nourhan Nabil', N'nourhan.nabil@srms.edu', EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'01077778888' AS NVARCHAR(20))), '2006-05-09', N'Cyber Security', 1, 1);

INSERT INTO dbo.INSTRUCTOR (Instructor_ID, Full_Name, Email, Clearance_Level, Classification_Level)
VALUES
(201, N'Dr. Ahmed Hassan', N'ahmed.hassan@srms.edu', 2, 1),
(202, N'Dr. Mona Adel',    N'mona.adel@srms.edu',    2, 1);

INSERT INTO dbo.USERS (Username_Encrypted, Username_Hash, Password_Encrypted, Password_Hash, Full_Name, Email, User_Role, Clearance_Level, Classification_Level, Student_Key, Instructor_ID)
VALUES
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'admin1' AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'admin1' AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Admin@123' AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Admin@123' AS NVARCHAR(100))), N'System Admin',     N'admin1@srms.edu',       N'Admin',      3, 3, NULL, NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'inst1'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'inst1'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Inst@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Inst@123'  AS NVARCHAR(100))), N'Dr. Ahmed Hassan', N'ahmed.hassan@srms.edu', N'Instructor', 2, 3, NULL, 201),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'inst2'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'inst2'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Inst@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Inst@123'  AS NVARCHAR(100))), N'Dr. Mona Adel',    N'mona.adel@srms.edu',    N'Instructor', 2, 3, NULL, 202),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'ta1'    AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'ta1'    AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Ta@123'    AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Ta@123'    AS NVARCHAR(100))), N'Eng. Karim Adel',  N'ta1@srms.edu',          N'TA',         1, 3, NULL, NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'ta2'    AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'ta2'    AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Ta@123'    AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Ta@123'    AS NVARCHAR(100))), N'Eng. Hana Magdy',  N'ta2@srms.edu',          N'TA',         1, 3, NULL, NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'stud1'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'stud1'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Stud@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Stud@123'  AS NVARCHAR(100))), N'Omar Khaled',      N'omar.khaled@srms.edu',  N'Student',    1, 3, 1,    NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'stud2'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'stud2'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Stud@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Stud@123'  AS NVARCHAR(100))), N'Salma Tarek',      N'salma.tarek@srms.edu',  N'Student',    1, 3, 2,    NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'stud3'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'stud3'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Stud@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Stud@123'  AS NVARCHAR(100))), N'Youssef Samir',    N'youssef.samir@srms.edu',N'Student',    1, 3, 3,    NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'stud4'  AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'stud4'  AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Stud@123'  AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Stud@123'  AS NVARCHAR(100))), N'Nourhan Nabil',    N'nourhan.nabil@srms.edu',N'Student',    1, 3, 4,    NULL),
(EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'guest1' AS NVARCHAR(50))), HASHBYTES('SHA2_256', CAST(N'guest1' AS NVARCHAR(50))), EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'Guest@123' AS NVARCHAR(100))), HASHBYTES('SHA2_256', CAST(N'Guest@123' AS NVARCHAR(100))), N'Public Guest',     N'guest1@srms.edu',       N'Guest',      0, 3, NULL, NULL);

INSERT INTO dbo.COURSE (Course_ID, Course_Name, Description, Public_Info, Classification_Level)
VALUES
(101, N'Database Security', N'Covers RBAC, MLS, Inference Control, Flow Control, and AES Encryption.', N'Open to CS and Data Science students - 3 Credit Hours - Fall Semester', 0),
(102, N'Data Mining',       N'Covers classification, clustering, and pattern discovery.',              N'Open to Level 3 students - 3 Credit Hours - Fall Semester',           0);

INSERT INTO dbo.STUDENT_COURSE (Student_Key, Course_ID, Is_Active, Classification_Level)
VALUES
(1, 101, 1, 1),
(2, 101, 1, 1),
(3, 101, 1, 1),
(4, 101, 1, 1),
(1, 102, 1, 1),
(2, 102, 1, 1);

INSERT INTO dbo.COURSE_TA (TA_User_ID, Course_ID, Classification_Level)
VALUES
((SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'ta1' AS NVARCHAR(50)))), 101, 1),
((SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'ta2' AS NVARCHAR(50)))), 102, 1);

INSERT INTO dbo.COURSE_INSTRUCTOR (Instructor_User_ID, Course_ID, Classification_Level)
VALUES
((SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'inst1' AS NVARCHAR(50)))), 101, 1),
((SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'inst2' AS NVARCHAR(50)))), 102, 1);

INSERT INTO dbo.GRADES (Student_Key, Course_ID, Grade_Value_Encrypted, Is_Published, Classification_Level)
VALUES
(1, 101, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'92.50' AS NVARCHAR(20))), 1, 2),
(2, 101, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'85.00' AS NVARCHAR(20))), 1, 2),
(3, 101, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'78.00' AS NVARCHAR(20))), 0, 2),
(4, 101, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'88.50' AS NVARCHAR(20))), 1, 2),
(1, 102, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'95.00' AS NVARCHAR(20))), 1, 2),
(2, 102, EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'81.00' AS NVARCHAR(20))), 0, 2);

INSERT INTO dbo.ATTENDANCE (Student_Key, Course_ID, Status, Classification_Level)
VALUES
(1, 101, 1, 1),
(2, 101, 1, 1),
(3, 101, 0, 1),
(4, 101, 1, 1),
(1, 102, 1, 1),
(2, 102, 0, 1);

INSERT INTO dbo.ROLE_REQUESTS (User_ID, Username_Encrypted, [Current_Role], Requested_Role, Reason, Comments, Status, Classification_Level)
VALUES
(
    (SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'stud1' AS NVARCHAR(50)))),
    EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'stud1' AS NVARCHAR(50))),
    N'Student', N'TA',
    N'Completed Database Security with grade A and assisting lab sessions.',
    N'Recommended by Dr. Ahmed Hassan',
    N'Pending', 3
),
(
    (SELECT User_ID FROM dbo.USERS WHERE Username_Hash = HASHBYTES('SHA2_256', CAST(N'ta2' AS NVARCHAR(50)))),
    EncryptByKey(Key_GUID(N'SRMS_AES_Key'), CAST(N'ta2' AS NVARCHAR(50))),
    N'TA', N'Instructor',
    N'Completed M.Sc. thesis and prepared full Data Mining lectures.',
    N'Available for Fall Semester',
    N'Pending', 3
);

CLOSE SYMMETRIC KEY SRMS_AES_Key;
GO
