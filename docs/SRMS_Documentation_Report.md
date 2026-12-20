# Secure Student Records Management System (SRMS)
## Project Documentation Report

**Course:** Database Security — Fall 2025 (Term Project — Phase 2)  
**Deliverable:** Part A (Core Security Models + Bonus) & Part B (Role Upgrade Request Workflow)  
**Database Engine:** Microsoft SQL Server (T-SQL)  
**Application Layer:** Python 3.10+ (Tkinter + `pyodbc`)  

---

## Table of Contents

1. [Project Overview & Architecture](#1-project-overview--architecture)
2. [Database Schema Description](#2-database-schema-description)
3. [Security Models Implementation & Test Cases](#3-security-models-implementation--test-cases)
   - 3.1 [Access Control (RBAC)](#31-access-control-rbac)
   - 3.2 [Inference Control](#32-inference-control)
   - 3.3 [Flow Control (+2 Bonus)](#33-flow-control-2-bonus)
   - 3.4 [Multilevel Security — Bell–LaPadula (+1 Bonus)](#34-multilevel-security--belllapadula-1-bonus)
   - 3.5 [Encryption at Rest (AES-256 + SHA-256)](#35-encryption-at-rest-aes-256--sha-256)
4. [Role-Based GUI Application](#4-role-based-gui-application)
5. [Part B: Role Upgrade Request Workflow](#5-part-b-role-upgrade-request-workflow)
6. [Summary of Verification Suite](#6-summary-of-verification-suite)

---

## 1. Project Overview & Architecture

The **Secure Student Records Management System (SRMS)** manages sensitive academic records (student profiles, grades, attendance, course catalogs, instructor profiles, and user accounts) while enforcing all security policies directly at the **Microsoft SQL Server** layer and reinforcing them in the **Python Tkinter** desktop client.

### 1.1 Architectural Design
- **Database Security Layer (`database/01_*.sql` – `07_*.sql`, combined in `database/build_all.sql`)**: Enforces 5 SQL Server roles (`Admin`, `Instructor`, `TA`, `Student`, `GuestRole`), explicit `GRANT`/`REVOKE`/`DENY`, 28 caller-verified public stored procedures (`AS CALLER` + `fn_GetVerifiedUserID()`), 11 non-granted internal cryptographic/DDL helpers (`*_Internal` with `EXECUTE AS OWNER`), 11 security views, 9 triggers, and a 3-tier AES-256 encryption hierarchy.
- **Application Core Layer (`gui/srms/core/`)**: Manages a dedicated non-pooled `pyodbc` connection per logged-in user (`pyodbc.pooling = False`), impersonates the SQL Server database user (`EXECUTE AS USER`), executes exclusively parameterized stored procedures (`EXEC dbo.usp_*`), translates SQL refusals cleanly, and enforces client-side copy/paste/export blocking (`flow_guard.py`).
- **Presentation Layer (`gui/srms/ui/`)**: Routes each authenticated role strictly to permitted tabs (`router.py`) with classification banners and automatic clipboard wiping on tab switch and logout.

### 1.2 Anti-Spoofing Session Verification
All 28 public stored procedures run `AS CALLER` so `USER_NAME()` inside `dbo.fn_GetVerifiedUserID()` always identifies the real impersonated database user (`admin1`, `inst1`, `ta1`, `stud1`, `guest1`). The function hashes `USER_NAME()` with `SHA2_256` and verifies it matches `SESSION_CONTEXT(N'User_ID')`. Any attempt to forge `SESSION_CONTEXT` is rejected with error `50001`. Only the 11 internal helpers that open `SRMS_AES_Key` or run role DDL execute `WITH EXECUTE AS OWNER`, with zero direct `GRANT` to any role (reachable strictly via SQL Server Ownership Chaining).

---

## 2. Database Schema Description

### 2.1 Security Classification Lattice (MLS)

| Level | Classification | Assigned Roles (Clearance) | Database Tables (Object Classification) |
|---:|---|---|---|
| `0` | Unclassified (Public) | `Guest` | `COURSE` |
| `1` | Confidential | `Student`, `TA` | `STUDENT`, `INSTRUCTOR`, `ATTENDANCE`, `STUDENT_COURSE`, `COURSE_TA`, `COURSE_INSTRUCTOR` |
| `2` | Secret | `Instructor` | `GRADES` |
| `3` | Top Secret | `Admin` | `USERS`, `ROLE_REQUESTS`, `SECURITY_AUDIT_LOG` |

### 2.2 Detailed Table Descriptions

#### 2.2.1 `dbo.STUDENT` (Classification: Level 1 – Confidential)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `Student_Key` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Surrogate PK maintaining FK integrity |
| `Student_Number_Encrypted` | `VARBINARY(256)` | `NOT NULL` | AES-256 encrypted Student ID (`EncryptByKey`) |
| `Full_Name` | `NVARCHAR(100)` | `NOT NULL` | Confidential |
| `Email` | `NVARCHAR(100)` | `NOT NULL, UNIQUE` | Confidential |
| `Phone_Encrypted` | `VARBINARY(256)` | `NULL` | AES-256 encrypted phone (`EncryptByKey`) |
| `DOB` | `DATE` | `NOT NULL` | Confidential |
| `Department` | `NVARCHAR(50)` | `NOT NULL` | Unclassified (used in department statistics) |
| `Clearance_Level` | `INT` | `DEFAULT 1, CHECK (0..3)` | Subject MLS clearance level |
| `Classification_Level` | `TINYINT` | `DEFAULT 1, CHECK (0..3)` | Object MLS classification level |

#### 2.2.2 `dbo.INSTRUCTOR` (Classification: Level 1 – Confidential | Subject Clearance: Level 2 – Secret)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `Instructor_ID` | `INT` | `PRIMARY KEY` | Confidential |
| `Full_Name` | `NVARCHAR(100)` | `NOT NULL` | Confidential |
| `Email` | `NVARCHAR(100)` | `NOT NULL, UNIQUE` | Confidential |
| `Clearance_Level` | `INT` | `DEFAULT 2, CHECK (0..3)` | Subject MLS clearance level (Secret) |
| `Classification_Level` | `TINYINT` | `DEFAULT 1, CHECK (0..3)` | Object MLS classification level |

#### 2.2.3 `dbo.COURSE` (Classification: Level 0 – Unclassified / Public)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `Course_ID` | `INT` | `PRIMARY KEY` | Public |
| `Course_Name` | `NVARCHAR(100)` | `NOT NULL` | Unclassified |
| `Description` | `NVARCHAR(MAX)` | `NULL` | Unclassified (restricted from Guest via RBAC) |
| `Public_Info` | `NVARCHAR(MAX)` | `NULL` | Visible to Guest via `vw_PublicCourseInfo` |
| `Classification_Level` | `TINYINT` | `DEFAULT 0, CHECK (0..3)` | Object MLS classification level |

#### 2.2.4 `dbo.GRADES` (Classification: Level 2 – Secret)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `Grade_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Secret |
| `Student_Key` | `INT` | `NOT NULL, FK → STUDENT` | References student with AES-encrypted ID |
| `Course_ID` | `INT` | `NOT NULL, FK → COURSE, UQ(Student_Key, Course_ID)` | Secret |
| `Grade_Value_Encrypted` | `VARBINARY(256)` | `NOT NULL` | AES-256 encrypted grade (`EncryptByKey`) |
| `Date_Entered` | `DATETIME2(0)` | `DEFAULT SYSDATETIME()` | Instructor/Admin only (withheld from Students) |
| `Is_Published` | `BIT` | `DEFAULT 0` | Controls published grade visibility to Students |
| `Classification_Level` | `TINYINT` | `DEFAULT 2, CHECK (0..3)` | Object MLS classification level |

#### 2.2.5 `dbo.ATTENDANCE` (Classification: Level 1 – Confidential)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `Attendance_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Confidential |
| `Student_Key` | `INT` | `NOT NULL, FK → STUDENT` | Confidential |
| `Course_ID` | `INT` | `NOT NULL, FK → COURSE` | Confidential |
| `Status` | `BIT` | `NOT NULL` | `1 = Present`, `0 = Absent` |
| `Date_Recorded` | `DATETIME2(0)` | `DEFAULT SYSDATETIME()` | Confidential |
| `Classification_Level` | `TINYINT` | `DEFAULT 1, CHECK (0..3)` | Confidential (enables Student/TA NRU consistency) |

#### 2.2.6 `dbo.USERS` (Classification: Level 3 – Top Secret)
| Column | Data Type | Constraints | Security / Notes |
|---|---|---|---|
| `User_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Internal user identifier |
| `Username_Encrypted` | `VARBINARY(256)` | `NOT NULL` | AES-256 encrypted username |
| `Username_Hash` | `VARBINARY(64)` | `NOT NULL, UNIQUE` | `SHA2_256` hash for indexed lookup |
| `Password_Encrypted` | `VARBINARY(256)` | `NOT NULL` | AES-256 encrypted password (at rest) |
| `Password_Hash` | `VARBINARY(64)` | `NOT NULL` | `SHA2_256` hash (secure login verification) |
| `Full_Name`, `Email` | `NVARCHAR(100)` | `NULL` | Account profile attributes |
| `User_Role` | `NVARCHAR(20)` | `CHECK (Admin, Instructor, TA, Student, Guest)` | Enforces valid application role |
| `Clearance_Level` | `INT` | `CK_USERS_Role_Clearance` | Strictly coupled to `User_Role` (`0`–`3`) |
| `Classification_Level` | `TINYINT` | `DEFAULT 3, CHECK (0..3)` | Top Secret |
| `Student_Key`, `Instructor_ID` | `INT` | `FK`, `CK_USERS_Entity`, Filtered Unique Indexes | Enforces 1-to-1 entity linkage per role |

#### 2.2.7 Supporting & Governance Tables
- **`dbo.STUDENT_COURSE` (Level 1)**: `(Student_Key, Course_ID)` composite PK, `Enrollment_Date`, `Is_Active`. Tracks active enrollments and supports Inference Control group counts.
- **`dbo.COURSE_TA` (Level 1)**: `(TA_User_ID, Course_ID)` composite PK, `Assigned_Date`. Scopes TA visibility strictly to assigned courses.
- **`dbo.COURSE_INSTRUCTOR` (Level 1)**: `(Instructor_User_ID, Course_ID)` composite PK, `Assigned_Date`. Scopes Instructor grade/attendance access to assigned courses.
- **`dbo.ROLE_REQUESTS` (Level 3 — Part B)**: `Request_ID (PK)`, `User_ID (FK)`, `Username_Encrypted`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, `Status` (`Pending`/`Approved`/`Denied`), `Reviewed_By_User_ID (FK)`, `Reviewed_At`, `Classification_Level`.
- **`dbo.SECURITY_AUDIT_LOG` (Level 3)**: `Audit_ID (PK)`, `User_ID`, `Action_Type`, `Source_Object`, `Target_Object`, `Outcome`, `Details`, `Logged_At`, `Classification_Level`. Records Flow Control events, NWD blocks, and Trusted Subject operations.

### 2.3 Key Schema Design Rationale
1. **Surrogate `Student_Key` with AES-256 `Student_Number_Encrypted`**: Because SQL Server's `EncryptByKey()` uses random IVs (non-deterministic output), encrypted values cannot directly participate in SQL PK/FK joins. `Student_Key` preserves relational integrity while the actual Student ID remains encrypted at rest.
2. **Dual `Password_Encrypted` and `Password_Hash`**: Storing both AES-256 ciphertext and `SHA2_256` hashes satisfies both Encryption-at-Rest (Section 4.5) and hashed login authentication (Section 5.1).
3. **`ATTENDANCE` Classification and Trusted Subjects**: Classifying `ATTENDANCE` at Level 1 (`Confidential`) allows `Student` and `TA` (Clearance 1) to read/manage attendance without violating Bell–LaPadula No Read Up. Higher-clearance writes by `Instructor` (2) and `Admin` (3) are executed as audited **Trusted Subject** operations logged in `SECURITY_AUDIT_LOG`.
4. **Published Grades Declassification**: `vw_StudentPublishedGrades` exposes only published grades (`Is_Published = 1`) for the authenticated student without `Date_Entered`, reconciling the Security Matrix with Section 5.5.

> **[Figure 1 — Insert Screenshot: Database Schema & Objects in SSMS]**  
> *Where to capture:* Open **SSMS** → expand **Databases → SRMS → Tables**, **Views**, **Programmability → Stored Procedures**, and **Security → Roles → Database Roles** (or create a Database Diagram showing the 11 tables and their foreign keys).

---

## 3. Security Models Implementation & Test Cases

### 3.1 Access Control (RBAC)

#### Implementation
- 5 SQL Server database roles (`[Admin]`, `[Instructor]`, `[TA]`, `[Student]`, `[GuestRole]`) with 10 `WITHOUT LOGIN` users (`database/07_roles_and_permissions.sql`).
- Explicit `GRANT`, `REVOKE`, and `DENY` rules prevent direct table access by non-Admin roles and enforce least privilege on every stored procedure.
- Role-based tab visibility enforced in `gui/srms/ui/router.py`.

#### Security Matrix

| Capability / Operation | Admin (Lvl 3) | Instructor (Lvl 2) | TA (Lvl 1) | Student (Lvl 1) | Guest (Lvl 0) |
|---|:---:|:---:|:---:|:---:|:---:|
| View own profile | Yes | Yes | Yes | Yes | No |
| Edit own profile | Yes | Yes | Yes | No | No |
| View grades | Yes (All) | Yes (Assigned) | No | Yes (Published Own) | No |
| Edit / enter grades | Yes (All) | Yes (Assigned) | No | No | No |
| View attendance | Yes (All) | Yes (Assigned) | Yes (Assigned) | Yes (Own Only) | No |
| Edit / manage attendance | Yes (All) | Yes (Assigned) | Yes (Assigned) | No | No |
| Manage users & assign roles | Yes | No | No | No | No |
| View public course info | Yes | Yes | Yes | Yes | Yes |
| View full course details | Yes | Yes | Yes | Yes | No |
| View student records | Yes (All) | Yes (Assigned) | Yes (Assigned) | Yes (Own Only) | No |
| Attendance & dept stats (`>= 3`) | Yes | Yes | Yes | Yes | No |
| Grade statistics (`>= 3`) | Yes (All) | Yes (Assigned) | No | No | No |
| MLS Read / NWD / Flow checks | Yes | Yes | Yes | Yes | GUI: No / SQL: Lvl 0 |
| Transfer classified data (Flow) | Yes | Yes | Yes | No | No |
| Submit role upgrade request (Part B) | No | No | Yes (→ Inst) | Yes (→ TA/Inst) | No |
| Approve / deny role requests (Part B) | Yes | No | No | No | No |

#### RBAC & Anti-Spoofing Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `RBAC-01` | `guest1` | Log in through GUI | Only the `Public Courses` tab is displayed. | PASS |
| `RBAC-02` | `guest1` | Run `SELECT * FROM dbo.COURSE` in SSMS | Denied by SQL `DENY SELECT ON dbo.COURSE`. | PASS |
| `RBAC-03` | `stud1` | Execute `dbo.usp_EditOwnProfile` | Blocked (`RBAC Violation` + SQL `DENY EXECUTE`). | PASS |
| `RBAC-04` | `ta1` | Execute `dbo.usp_GetMyAssignedCourseGrades` | Blocked (`No access to grades` + SQL `DENY EXECUTE`). | PASS |
| `RBAC-05` | `ta1` | Execute `dbo.usp_GetCourseGradeStatistics` | Blocked in SQL and hidden in GUI. | PASS |
| `RBAC-06` | `guest1` | Set `SESSION_CONTEXT('User_ID') = 1` and call `usp_MLS_ReadByClassification 3` | Blocked (`50001: Authentication Error`) by `fn_GetVerifiedUserID()`. | PASS |

> **[Figure 2 — Insert Screenshot: RBAC & Anti-Spoofing Verification in SSMS]**  
> *Where to capture:* Open `database/08_verification_tests.sql` in **SSMS**, select and run **Test 2, Test 3, Test 4, and Test 5**, and capture the Results pane showing `PASS: SESSION_CONTEXT Spoofing Blocked`, `PASS: Guest Direct COURSE Blocked`, `PASS: Student Edit Own Profile Blocked`, and `PASS: TA View Grades Blocked`.

---

### 3.2 Inference Control

#### Implementation
- Query Set Size Control (`minimum group size = 3`) enforced via `HAVING COUNT(DISTINCT Student_Key) >= 3` in `vw_Restricted_CourseStats` and `vw_Restricted_DepartmentStats`, and explicit pre-checks in `usp_GetCourseStats`, `usp_GetDepartmentStats`, and `usp_GetCourseGradeStatistics`.
- Grade statistics are restricted strictly to `Admin` and `Instructor` (preventing TAs from inferring student grades).

#### Inference Control Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `INF-01` | `ta1` | `usp_GetCourseStats @Course_ID = 101` (4 students) | Allowed — returns aggregate attendance rate. | PASS |
| `INF-02` | `ta1` | `usp_GetCourseStats @Course_ID = 102` (2 students) | Blocked (`Inference Control Violation: Query set size < 3`). | PASS |
| `INF-03` | `stud1` | `usp_GetDepartmentStats @Department = N'Data Science'` (3 students) | Allowed — returns department statistics. | PASS |
| `INF-04` | `stud1` | `usp_GetDepartmentStats @Department = N'Cyber Security'` (1 student) | Blocked (`Inference Control Violation: Query set size < 3`). | PASS |

> **[Figure 3 — Insert Screenshot: Inference Control in GUI]**  
> *Where to capture:* Launch `py -3.13 gui/main.py` → log in as `ta1` (`Ta@123`) → open **Statistics → Per Course** → take a screenshot of Course ID `101` (**Load** showing results) and Course ID `102` (**Load** showing the `"Security Policy Enforced by Database"` warning popup).

---

### 3.3 Flow Control (+2 Bonus)

#### Implementation
- **Database Downflow Prevention**: `usp_PreventDownflow` and `usp_TransferClassifiedData` block any transfer where `Target_Classification < Source_Classification` and log every attempt in `SECURITY_AUDIT_LOG`.
- **Declassification Triggers (`05_triggers_flow_and_nwd.sql`)**: `AFTER UPDATE` triggers on all 7 classified tables (`GRADES`, `ATTENDANCE`, `ROLE_REQUESTS`, `USERS`, `SECURITY_AUDIT_LOG`, `STUDENT`, `INSTRUCTOR`) roll back any `UPDATE` attempting to lower `Classification_Level`.
- **GUI Export & Copy/Paste Blocking (+2 Bonus — `gui/srms/core/flow_guard.py`)**:
  - *Block Export (+1)*: No export, save, or print buttons exist; `Ctrl+S` and `Ctrl+P` are blocked globally.
  - *Disable Copy/Paste (+1)*: Blocks `Ctrl+C/X/V/A`, `Ctrl+Insert`, `Shift+Insert`, `Shift+Delete`, right-click, and drag-copy on Secret/Top Secret panels, flashes a `[BLOCKED]` message in `ClassBanner`, and wipes the OS clipboard on tab change and logout.

#### Flow Control Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `FLOW-01` | `inst1` | Transfer `STUDENT (1)` → `GRADES (2)` | Allowed (upward flow) and logged in `SECURITY_AUDIT_LOG`. | PASS |
| `FLOW-02` | `inst1` | Transfer `GRADES (2)` → `COURSE (0)` | Blocked (`Flow Control Violation: Downflow blocked`). | PASS |
| `FLOW-03` | `dbo` | `UPDATE GRADES SET Classification_Level = 0` and `UPDATE USERS SET Classification_Level = 1` | Rolled back by `trg_GRADES_PreventDownflow` and `trg_USERS_PreventDownflow`. | PASS |
| `FLOW-04` | `inst1` | Press `Ctrl+C`, `Ctrl+S`, `Ctrl+P`, or right-click on `Grades` (Secret) | Banner flashes `[BLOCKED]`; pasting into Notepad yields empty clipboard. | PASS |

> **[Figure 4 — Insert Screenshot: Flow Control Downflow Block & GUI Copy/Export Blocking (+2 Bonus)]**  
> *Where to capture:* Log in as `inst1` (`Inst@123`) → **(a)** open **Security Lab**, select Source `GRADES` → Target `COURSE`, click **Attempt Transfer** and capture the blocked dialog; **(b)** open **Grades**, press `Ctrl+C`, and capture the `[BLOCKED] Copy / cut / paste is blocked` notice in the banner.

---

### 3.4 Multilevel Security — Bell–LaPadula (+1 Bonus)

#### Implementation
- **No Read Up (NRU)**: Enforced in `usp_MLS_ReadByClassification` (`@Clearance < @TargetLevel` → `THROW 50071`) and classification views (`vw_MLS_Courses`, `vw_MLS_Students`, `vw_MLS_Grades`, `vw_MLS_RoleRequests`) combined with RBAC row-scoping.
- **No Write Down (+1 Bonus)**: Enforced via `usp_EnforceNoWriteDown` (`@Clearance > @TargetClass` → `THROW 50042`), called in write procedures and reinforced by `trg_COURSE_NoWriteDown` and `trg_STUDENT_NoWriteDown`.

#### MLS Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `MLS-01` | `stud1` (Lvl 1) | `usp_MLS_ReadByClassification @TargetLevel = 1` | Allowed — returns only `stud1`'s own record. | PASS |
| `MLS-02` | `stud1` (Lvl 1) | `usp_MLS_ReadByClassification @TargetLevel = 2` (Secret) | Blocked (`MLS No Read Up (NRU) Violation`). | PASS |
| `MLS-03` | `inst1` (Lvl 2) | `usp_EnforceNoWriteDown @Target_Table = N'STUDENT'` (Lvl 1) | Blocked (`MLS No Write Down (NWD) Violation`) and audit-logged. | PASS |
| `MLS-04` | `admin1` (Lvl 3) | `usp_MLS_ReadByClassification @TargetLevel = 3` (Top Secret) | Allowed — returns `ROLE_REQUESTS` metadata. | PASS |

> **[Figure 5 — Insert Screenshot: MLS No Read Up & No Write Down (+1 Bonus) in Security Lab]**  
> *Where to capture:* **(a)** Log in as `stud1` (`Stud@123`) → **Security Lab** → Target Level `2` → **Attempt Read** (capture NRU block); **(b)** log in as `inst1` (`Inst@123`) → **Security Lab** → Target Table `STUDENT` → **Attempt Write (No Write Down)** (capture NWD block).

---

### 3.5 Encryption at Rest (AES-256 + SHA-256)

#### Implementation
- **Key Hierarchy (`01_create_database_and_encryption.sql`)**: `Database Master Key` → Certificate `SRMS_Cert` → Symmetric Key `SRMS_AES_Key` (`AES_256`).
- **Encrypted Columns**: `STUDENT.Student_Number_Encrypted`, `STUDENT.Phone_Encrypted`, `GRADES.Grade_Value_Encrypted`, `USERS.Username_Encrypted`, `USERS.Password_Encrypted`, `ROLE_REQUESTS.Username_Encrypted`.
- **Secure Login Hashing**: `USERS.Username_Hash` and `USERS.Password_Hash` (`SHA2_256`) verified inside `usp_LoginUser_Internal`. Every key open is closed inside `TRY/CATCH`.

#### Encryption Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `ENC-01` | `dbo` | `SELECT` encrypted columns without opening symmetric key | Returns unreadable binary ciphertext (`0x00...`). | PASS |
| `ENC-02` | `dbo` | Run `08_verification_tests.sql` Test 1 (`OPEN SYMMETRIC KEY` + `DecryptByKey()`) | Accurately decrypts Usernames, Student IDs (`1001`–`1004`), Phones, and Grades (`92.50`, etc.). | PASS |
| `ENC-03` | `stud1` | Login with wrong password vs. valid password (`Stud@123`) | Generic auth failure vs. verified session via `SHA2_256`. | PASS |

> **[Figure 6 — Insert Screenshot: AES-256 Ciphertext vs. `DecryptByKey()` Output in SSMS]**  
> *Where to capture:* Open `database/08_verification_tests.sql` in **SSMS**, highlight and execute **Test 1** (lines 11–34), and capture the Results table showing raw `0x...` encrypted columns next to their decrypted plaintext columns.

---

## 4. Role-Based GUI Application

The desktop client (`gui/main.py`) separates core database/security infrastructure (`gui/srms/core/`) from role-based UI screens (`gui/srms/ui/`). Database calls run asynchronously on a background worker thread so the interface remains responsive, and `show_technical_errors = false` prevents leaking raw ODBC error details.

| Role / Screen | Clearance | Visible Tabs (`gui/srms/ui/router.py`) | Key Enforced Constraints |
|---|---|---|---|
| **Login Form** | Pre-Auth | Sign In (`Username`, masked `Password`) | `SHA2_256` hashed login; automatic role & clearance detection; password cleared immediately after submit. |
| **Admin** | 3 – Top Secret | My Profile, Manage Users, Pending Role Requests, Grades, Attendance, Public Courses, Course Details, Statistics (incl. Grades), Security Lab | Full user creation (regex-validated) & role assignment; Top Secret `flow_guard` enabled. |
| **Instructor** | 2 – Secret | My Profile, Grades, Attendance, Public Courses, Course Details, Statistics (incl. Grades), Security Lab | Scoped to assigned courses; Secret `flow_guard` enabled on Grades. |
| **TA** | 1 – Confidential | My Profile, My Students, Attendance, Public Courses, Course Details, Statistics (No Grades), Request Role Upgrade, Security Lab | Assigned courses only; zero access to grades or grade statistics. |
| **Student** | 1 – Confidential | My Profile (Read-Only), My Attendance, My Published Grades, Public Courses, Course Details, Statistics (No Grades), Request Role Upgrade, Security Lab | Own records only; read-only profile; published grades only without `Date_Entered`. |
| **Guest** | 0 – Public | Public Courses *(single tab only)* | Complete isolation from all internal data and features. |

> **[Figure 7 — Insert Screenshot: Login, Guest, Student, and TA GUI Views]**  
> *Where to capture:* Launch `py -3.13 gui/main.py` and capture: **(a)** Login window; **(b)** `guest1` (`Guest@123`) showing only `Public Courses`; **(c)** `stud1` (`Stud@123`) on `My Profile` and `My Published Grades`; **(d)** `ta1` (`Ta@123`) on `My Students` confirming no `Grades` tab exists.

> **[Figure 8 — Insert Screenshot: Admin & Instructor GUI Views]**  
> *Where to capture:* Launch `py -3.13 gui/main.py` and capture: **(a)** `admin1` (`Admin@123`) on `Manage Users`; **(b)** `inst1` (`Inst@123`) on `Grades` showing decrypted grades and `Date_Entered`.

---

## 5. Part B: Role Upgrade Request Workflow

### 5.1 Student / TA Request Submission
- **GUI Interface**: Dedicated **`Request Role Upgrade`** tab (`gui/srms/ui/screens/role_requests.py`) available to `Student` (`→ TA`, `→ Instructor`) and `TA` (`→ Instructor`).
- **Inputs**: Target role dropdown, required reason/justification, and optional comments.
- **Database Enforcement**: Calls `dbo.usp_SubmitRoleRequest`, recording `User_ID`, AES-encrypted username, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, and `Status = N'Pending'` in `dbo.ROLE_REQUESTS`. Does **not** modify `dbo.USERS`, prevents duplicate pending requests, and rejects direct self-service requests to `Admin`.

### 5.2 Admin Pending Requests Dashboard
- **GUI Interface**: Dedicated **`Pending Role Requests`** tab in the Admin GUI calling `dbo.usp_Admin_GetPendingRoleRequests`.
- **Displayed Columns**: `Request_ID`, `Username`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, `Status (Pending)`.
- **Admin Actions (`dbo.usp_Admin_ReviewRoleRequest`)**:
  - **Approve**: Atomically updates `USERS.User_Role`, `Clearance_Level`, entity linkage (preserving `Full_Name`), SQL Server role membership (`ALTER ROLE ... DROP/ADD MEMBER`), and marks the request `Approved`.
  - **Deny**: Updates only the request status to `Denied`, leaving the user's role unchanged.

#### Part B Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| `PARTB-01` | `stud2` | Submit upgrade request (`Student → TA`) with reason & comment | Saved in `ROLE_REQUESTS` as `Pending`; `stud2` remains `Student`. | PASS |
| `PARTB-02` | `stud1` | Submit second request while one is already `Pending` | Blocked (`Validation Error: You already have a pending role request`). | PASS |
| `PARTB-03` | `admin1` | Click **Approve** on `stud2`'s request | Status becomes `Approved`; `USERS.User_Role` and SQL role update to `TA`. | PASS |
| `PARTB-04` | `admin1` | Click **Deny** on `stud1`'s request | Status becomes `Denied`; `stud1` remains `Student`. | PASS |

> **[Figure 9 — Insert Screenshot: Part B — Student Submitting Role Upgrade Request]**  
> *Where to capture:* Log in as `stud2` (`Stud@123`) → open **`Request Role Upgrade`** → select `TA`, type a reason and optional comment → click **Submit Request** → capture the table showing the new request with `Status: Pending` while the header still reads `Role: Student`.

> **[Figure 10 — Insert Screenshot: Part B — Admin Pending Role Requests & Post-Approval Verification]**  
> *Where to capture:* Log in as `admin1` (`Admin@123`) → **(a)** open **`Pending Role Requests`** showing `stud2` and `stud1` with all 6 required columns and **Approve / Deny** buttons; **(b)** approve `stud2` and deny `stud1`, then switch to **`Manage Users`** and capture `stud2` updated to `TA` while `stud1` remains `Student`.

---

## 6. Summary of Verification Suite

All 25 test cases across RBAC, Anti-Spoofing, Inference Control, Flow Control (+2 Bonus), MLS (+1 Bonus), AES-256 Encryption, and Part B are automated in `database/08_verification_tests.sql` (non-destructive via `BEGIN TRANSACTION ... ROLLBACK`) and verified end-to-end through the Python desktop GUI.
