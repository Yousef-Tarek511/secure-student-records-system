# Secure Student Records Management System (SRMS)
## Technical Documentation Report — Database Security (Fall 2025)

> **Export Tip:** Open this file in VS Code / Typora / Word (via Pandoc or copy-paste) to insert your captured screenshots at each `[Screenshot Placeholder]` and export directly to PDF/Word for submission alongside the filled Cover Sheet.

---

## 1. System Overview & Architecture

The **Secure Student Records Management System (SRMS)** enforces defense-in-depth across two layers:

1. **Database Layer (Microsoft SQL Server — `SRMS`)**: Enforces all five required security models — **RBAC**, **Inference Control**, **Flow Control**, **Multilevel Security (Bell–LaPadula)**, and **AES-256 Encryption at Rest** — plus the **Part B Role Upgrade Workflow**.
2. **Application Layer (Python Tkinter + `pyodbc`)**: Connects to SQL Server using a dedicated non-pooled connection per logged-in user, impersonates the authenticated SQL Server database user (`EXECUTE AS USER`), executes **only** parameterized stored procedures (`EXEC dbo.usp_*`), and applies GUI-level Flow Control restrictions on Secret/Top Secret panels.

### Security Architecture Summary
- **Anti-Spoofing Session Verification**: Every public stored procedure runs `AS CALLER` and calls `dbo.fn_GetVerifiedUserID()`, which verifies that `SESSION_CONTEXT(N'User_ID')` matches the actual SQL Server database user (`USER_NAME()`). Privileged AES-256 key opening and role DDL are isolated inside non-granted `*_Internal` (`WITH EXECUTE AS OWNER`) procedures reachable strictly via ownership chaining.
- **Zero Direct Table Access**: Non-admin roles receive `DENY SELECT/INSERT/UPDATE/DELETE` on base tables and interact strictly through verified views and stored procedures.

---

## 2. Database Schema Description

### Classification & Clearance Scale (MLS)
| Level | Label | Assigned Roles (Clearance) | Classified Tables (Object Level) |
|---:|---|---|---|
| **0** | Unclassified (Public) | `Guest` | `COURSE` |
| **1** | Confidential | `Student`, `TA` | `STUDENT`, `INSTRUCTOR`, `ATTENDANCE`, `STUDENT_COURSE`, `COURSE_TA`, `COURSE_INSTRUCTOR` |
| **2** | Secret | `Instructor` | `GRADES` |
| **3** | Top Secret | `Admin` | `USERS`, `ROLE_REQUESTS`, `SECURITY_AUDIT_LOG` |

### Core Tables

1. **`dbo.STUDENT` (Confidential — Level 1)**
   - `Student_Key INT IDENTITY PK` (surrogate key preserving relational FK integrity while the real Student ID is AES-encrypted)
   - `Student_Number_Encrypted VARBINARY(256)` *(AES-256 Encrypted)*
   - `Full_Name NVARCHAR(100)`, `Email NVARCHAR(100) UNIQUE`, `DOB DATE` *(Confidential)*
   - `Phone_Encrypted VARBINARY(256)` *(AES-256 Encrypted)*
   - `Department NVARCHAR(50)` *(Unclassified)*
   - `Clearance_Level INT DEFAULT 1`, `Classification_Level TINYINT DEFAULT 1`

2. **`dbo.INSTRUCTOR` (Confidential — Level 1; Subject Clearance = 2)**
   - `Instructor_ID INT PK`, `Full_Name NVARCHAR(100)`, `Email NVARCHAR(100) UNIQUE`, `Clearance_Level INT DEFAULT 2`, `Classification_Level TINYINT DEFAULT 1`

3. **`dbo.COURSE` (Unclassified — Level 0)**
   - `Course_ID INT PK`, `Course_Name NVARCHAR(100)`, `Description NVARCHAR(MAX)` *(non-Guest)*, `Public_Info NVARCHAR(MAX)` *(Visible to Guest)*, `Classification_Level TINYINT DEFAULT 0`

4. **`dbo.GRADES` (Secret — Level 2)**
   - `Grade_ID INT IDENTITY PK`, `Student_Key INT FK`, `Course_ID INT FK`
   - `Grade_Value_Encrypted VARBINARY(256)` *(AES-256 Encrypted)*
   - `Date_Entered DATETIME2(0)` *(Instructor/Admin only — omitted from Student published grades view)*
   - `Is_Published BIT DEFAULT 0`, `Classification_Level TINYINT DEFAULT 2`

5. **`dbo.ATTENDANCE` (Confidential — Level 1)**
   - `Attendance_ID INT IDENTITY PK`, `Student_Key INT FK`, `Course_ID INT FK`, `Status BIT`, `Date_Recorded DATETIME2(0)`, `Classification_Level TINYINT DEFAULT 1`
   - *Design Note (Bell–LaPadula Reconciliation)*: `ATTENDANCE` is classified at Level 1 (`Confidential`) so `Student` and `TA` (Clearance 1) can view/manage attendance without violating No Read Up. Higher-clearance writes by `Instructor` (2) and `Admin` (3) are treated as **Trusted Subject** operations and recorded in `dbo.SECURITY_AUDIT_LOG`.

6. **`dbo.USERS` (Top Secret — Level 3)**
   - `User_ID INT IDENTITY PK`, `Username_Encrypted VARBINARY(256)` *(AES-256)*, `Username_Hash VARBINARY(64) UNIQUE` *(SHA-256)*
   - `Password_Encrypted VARBINARY(256)` *(AES-256)*, `Password_Hash VARBINARY(64)` *(SHA-256 login verification)*
   - `Full_Name`, `Email`, `User_Role NVARCHAR(20)`, `Clearance_Level INT`, `Classification_Level TINYINT DEFAULT 3`, `Student_Key INT NULL FK`, `Instructor_ID INT NULL FK`
   - Enforced with `CK_USERS_Role_Clearance` and `CK_USERS_Entity` integrity constraints.

7. **Bridge & Governance Tables**
   - `dbo.STUDENT_COURSE`, `dbo.COURSE_TA`, `dbo.COURSE_INSTRUCTOR` (enforces TA/Instructor course-level isolation)
   - `dbo.ROLE_REQUESTS` *(Part B, Top Secret — Level 3)*: `Request_ID`, `User_ID`, `Username_Encrypted`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, `Status` (`Pending`/`Approved`/`Denied`), `Reviewed_By_User_ID`, `Reviewed_At`
   - `dbo.SECURITY_AUDIT_LOG` *(Top Secret — Level 3)*: records Flow Control, NWD blocks, safe transfers, and Trusted Subject writes.

> **[Screenshot Placeholder 1: SSMS Database Diagram / Tables & Keys in Object Explorer]**

---

## 3. Security Models & Test Cases

### 3.1 Access Control (RBAC)

#### Implementation Summary
- 5 SQL Roles created: `[Admin]`, `[Instructor]`, `[TA]`, `[Student]`, `[GuestRole]`.
- Explicit `GRANT`, `REVOKE`, and `DENY` permissions in `database/07_roles_and_permissions.sql`.
- Every GUI screen routes through `gui/srms/ui/router.py` matching the Security Matrix and executes only stored procedures.

#### Test Cases
| TC ID | Role / Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **RBAC-01** | `guest1` | Login to GUI | Sees **only** `Public Courses` tab (`Course_ID`, `Course_Name`, `Public_Info`). | PASS |
| **RBAC-02** | `guest1` | Run `SELECT * FROM dbo.COURSE` in SSMS | Denied by SQL `DENY SELECT ON dbo.COURSE TO [GuestRole]`. | PASS |
| **RBAC-03** | `stud1` | Attempt `EXEC dbo.usp_EditOwnProfile` | Blocked (`RBAC Violation: Only Admin, Instructor, and TA can edit their own profile`). | PASS |
| **RBAC-04** | `ta1` | Attempt `EXEC dbo.usp_GetMyAssignedCourseGrades` & `usp_GetCourseGradeStatistics` | Blocked at both SQL `DENY EXECUTE` and SP role check (`No access to grades`). | PASS |
| **RBAC-05** | `guest1` | Forge `SESSION_CONTEXT('User_ID') = 1` and call `usp_MLS_ReadByClassification 3` | Blocked (`Authentication Error: Valid user session not found`) via `fn_GetVerifiedUserID()`. | PASS |

> **[Screenshot Placeholder 2: Guest GUI (Public Courses only) & TA GUI (No Grades tab)]**  
> **[Screenshot Placeholder 3: SSMS Output of `08_verification_tests.sql` Tests 2–5]**

---

### 3.2 Inference Control

#### Implementation Summary
- Query Set Size Control (`HAVING COUNT(DISTINCT Student_Key) >= 3`) enforced in `vw_Restricted_CourseStats`, `vw_Restricted_DepartmentStats`, `usp_GetCourseStats`, `usp_GetDepartmentStats`, and `usp_GetCourseGradeStatistics`.
- Grade statistics are additionally restricted to `Admin` and `Instructor`.

#### Test Cases
| TC ID | Role / Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **INF-01** | `ta1` | Statistics → Per Course → Course ID `101` (4 students) | Allowed — returns attendance rate and student count (`4`). | PASS |
| **INF-02** | `ta1` | Statistics → Per Course → Course ID `102` (2 students) | **Blocked** (`Inference Control Violation: Query set size is less than 3`). | PASS |
| **INF-03** | `stud1` | Statistics → Per Department → `Data Science` (3 students) | Allowed — returns department statistics (`3`). | PASS |
| **INF-04** | `stud1` | Statistics → Per Department → `Cyber Security` (1 student) | **Blocked** (`Inference Control Violation: Query set size is less than 3`). | PASS |

> **[Screenshot Placeholder 4: GUI Statistics Tab — Course 101 Allowed vs Course 102 Blocked Warning Dialog]**

---

### 3.3 Flow Control (+2 Bonus)

#### Implementation Summary
- **Database Downflow Prevention**: `usp_PreventDownflow` and `usp_TransferClassifiedData` block any transfer where `Target_Classification < Source_Classification` and log every attempt in `SECURITY_AUDIT_LOG`.
- **Declassification Triggers**: `AFTER UPDATE` triggers on `GRADES`, `ATTENDANCE`, `ROLE_REQUESTS`, `USERS`, `STUDENT`, `INSTRUCTOR`, and `SECURITY_AUDIT_LOG` roll back any attempt to lower `Classification_Level`.
- **GUI Export & Copy/Paste Blocking (Bonus +2)**: Implemented in `gui/srms/core/flow_guard.py` on all Secret (2) and Top Secret (3) panels (`Grades`, `Manage Users`, `Pending Role Requests`, `Security Lab` table). Blocks `Ctrl+C/X/V/A`, `Ctrl+S`, `Ctrl+P`, right-click, and drag-copy, flashes a live `[BLOCKED]` alert in the panel banner, and wipes the clipboard on tab switch and logout.

#### Test Cases
| TC ID | Role / Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **FLOW-01** | `inst1` | Security Lab → Transfer `STUDENT` (1) → `GRADES` (2) | **Allowed** (upward flow). Logged in `SECURITY_AUDIT_LOG`. | PASS |
| **FLOW-02** | `inst1` | Security Lab → Transfer `GRADES` (2) → `COURSE` (0) | **Blocked** (`Flow Control Violation: Downflow from GRADES to COURSE is blocked`). | PASS |
| **FLOW-03** | `dbo` | `UPDATE dbo.GRADES SET Classification_Level = 0` & `UPDATE dbo.USERS SET Classification_Level = 1` | **Rolled back** by `trg_GRADES_PreventDownflow` and `trg_USERS_PreventDownflow`. | PASS |
| **FLOW-04** | `inst1` | Open `Grades` (Secret), press `Ctrl+C` / `Ctrl+S` / `Ctrl+P` / right-click | **Blocked** — banner flashes `[BLOCKED]`, clipboard remains empty when pasting into Notepad. | PASS |

> **[Screenshot Placeholder 5: Security Lab Blocking `GRADES -> COURSE` Downflow]**  
> **[Screenshot Placeholder 6: Grades / Manage Users Panel Showing `[BLOCKED] Copy / cut / paste is blocked` Banner]**

---

### 3.4 Multilevel Security — Bell–LaPadula (+1 Bonus)

#### Implementation Summary
- **No Read Up (NRU)**: Enforced in `usp_MLS_ReadByClassification` and classification views (`vw_MLS_Courses`, `vw_MLS_Students`, `vw_MLS_Grades`, `vw_MLS_RoleRequests`), combined with RBAC row-scoping so students/TAs never view unauthorized peers.
- **No Write Down (NWD — Bonus +1)**: Enforced via `usp_EnforceNoWriteDown` (called from write procedures and Security Lab) plus database triggers `trg_COURSE_NoWriteDown` and `trg_STUDENT_NoWriteDown`.

#### Test Cases
| TC ID | Role / Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **MLS-01** | `stud1` (Lvl 1) | Security Lab → Read Level `1` | Allowed — returns **only** `stud1`'s own row (RBAC + MLS scoped). | PASS |
| **MLS-02** | `stud1` (Lvl 1) | Security Lab → Read Level `2` (Secret) or `3` (Top Secret) | **Blocked** (`MLS No Read Up (NRU) Violation`). | PASS |
| **MLS-03** | `inst1` (Lvl 2) | Security Lab → Attempt Write to `STUDENT` (Lvl 1) or `COURSE` (Lvl 0) | **Blocked** (`MLS No Write Down (NWD) Violation`). | PASS |
| **MLS-04** | `admin1` (Lvl 3) | Security Lab → Read Level `3` | Allowed — returns Top Secret `ROLE_REQUESTS` metadata. | PASS |

> **[Screenshot Placeholder 7: Security Lab — Student Blocked on Level 2 (NRU) & Instructor Blocked Writing to `STUDENT` (NWD)]**

---

### 3.5 Encryption at Rest (AES-256 + SHA-256)

#### Implementation Summary
- 3-tier hierarchy: `CREATE MASTER KEY` → `CREATE CERTIFICATE SRMS_Cert` → `CREATE SYMMETRIC KEY SRMS_AES_Key WITH ALGORITHM = AES_256`.
- Encrypted columns: `STUDENT.Student_Number_Encrypted`, `STUDENT.Phone_Encrypted`, `GRADES.Grade_Value_Encrypted`, `USERS.Username_Encrypted`, `USERS.Password_Encrypted`, `ROLE_REQUESTS.Username_Encrypted`.
- Login authentication verifies `SHA2_256` hashes (`Username_Hash`, `Password_Hash`) and confirms decrypted username match inside `usp_LoginUser_Internal`.

#### Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **ENC-01** | `dbo` | `SELECT Student_Number_Encrypted, Phone_Encrypted, Grade_Value_Encrypted` without key | Displays binary ciphertext (`0x00...`) — unreadable at rest. | PASS |
| **ENC-02** | `dbo` | Run `08_verification_tests.sql` Test 1 (`DecryptByKey`) | Correctly decrypts Student IDs (`1001`..`1004`), Phones, Usernames, and Grades (`92.50`, etc.). | PASS |
| **ENC-03** | `stud1` | Login via GUI → Open `My Profile` and `My Published Grades` | Displays decrypted own profile & published grades; unpublished grades remain hidden. | PASS |

> **[Screenshot Placeholder 8: SSMS Side-by-Side Ciphertext vs `DecryptByKey()` Output from Test 1]**

---

## 4. Part B — Role Upgrade Request Workflow

#### Implementation Summary
- **Submission (`Student` / `TA`)**: Dedicated **Request Role Upgrade** screen calls `usp_SubmitRoleRequest`, saving `User_ID`, `Username_Encrypted`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, and `Status = 'Pending'` into `dbo.ROLE_REQUESTS` without altering `USERS.User_Role`.
- **Admin Dashboard**: Dedicated **Pending Role Requests** screen calls `usp_Admin_GetPendingRoleRequests` displaying `Request_ID`, `Username`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, `Status`.
- **Approve / Deny**: Calls `usp_Admin_ReviewRoleRequest`.
  - **Approve**: Atomically updates `USERS.User_Role`, `USERS.Clearance_Level`, SQL Role membership (`ALTER ROLE ... DROP/ADD MEMBER`), and marks request `Approved`.
  - **Deny**: Marks request `Denied` and leaves user's role unchanged.

#### Test Cases
| TC ID | Actor | Action Tested | Expected Result | Status |
|---|---|---|---|---|
| **PARTB-01** | `stud2` | Request Role Upgrade → Select `TA`, enter reason + comments → Submit | Request saved as `Pending`; `stud2` remains `Student`. | PASS |
| **PARTB-02** | `admin1` | Open `Pending Role Requests` → Select `stud2` → Click **Approve** | Request status becomes `Approved`; `stud2` role changes to `TA` in `Manage Users` and SQL Server roles. | PASS |
| **PARTB-03** | `admin1` | Open `Pending Role Requests` → Select `stud1` → Click **Deny** | Request status becomes `Denied`; `stud1` remains `Student`. | PASS |

> **[Screenshot Placeholder 9: Student Submitting Role Upgrade Request (Status: Pending)]**  
> **[Screenshot Placeholder 10: Admin Pending Role Requests Dashboard — Before & After Approve / Deny]**
