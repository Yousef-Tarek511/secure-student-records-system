# Secure Student Records Management System (SRMS)
## Comprehensive Technical Documentation Report

> **Course:** Database Security — Fall 2025 Term Project (Phase 2)  
> **Scope:** Part A Core Security Models (15 Marks) + Bonus Mechanisms (+3 Marks) + Part B Role Upgrade Workflow (10 Marks)  
> **Technology Stack:** Microsoft SQL Server (T-SQL) · Python 3.10+ (Tkinter + `pyodbc`)  
> **Repository:** [secure-student-records-system](https://github.com/Yousef-Tarek511/secure-student-records-system)

---

## Table of Contents

1. [Executive Summary & Project Objectives](#1-executive-summary--project-objectives)
2. [System & Security Architecture](#2-system--security-architecture)
3. [Database Schema & Data Dictionary](#3-database-schema--data-dictionary)
4. [Deep Dive: The Five Security Models (+3 Bonus)](#4-deep-dive-the-five-security-models-3-bonus)
5. [Desktop GUI Application & Role-Based Screens](#5-desktop-gui-application--role-based-screens)
6. [Part B: Role Upgrade Request Workflow](#6-part-b-role-upgrade-request-workflow)
7. [Comprehensive Test Cases & Screenshot Evidence](#7-comprehensive-test-cases--screenshot-evidence)
8. [Viva Defense Q&A Guide](#8-viva-defense-qa-guide)

---

## 1. Executive Summary & Project Objectives

The **Secure Student Records Management System (SRMS)** models a realistic academic records platform managing highly sensitive student profiles, grades, attendance records, instructor profiles, and authentication credentials. Rather than trusting application-side filtering, SRMS enforces **defense-in-depth** with **Microsoft SQL Server** acting as the authoritative security boundary and a layered **Python Tkinter** desktop client providing role-tailored views and client-side data-leakage guardrails.

### Alignment with Project Objectives

| # | Term Project Objective | SRMS Implementation |
|---|---|---|
| **1** | Design a secure SQL Server database schema | 11 normalized tables (`02_schema.sql`) with strict PK/FK integrity, check constraints (`CK_USERS_Role_Clearance`, `CK_USERS_Entity`), filtered unique indexes, and MLS `Classification_Level` (`0`–`3`) on every table. |
| **2** | Develop a functional GUI desktop application | Layered Python Tkinter application (`gui/srms/`) connected via non-pooled `pyodbc` sessions with background worker threading (`ThreadPoolExecutor`) so the UI never freezes. |
| **3** | Enforce Access Control via SQL roles & app RBAC | 5 SQL Server roles (`Admin`, `Instructor`, `TA`, `Student`, `GuestRole`), explicit `GRANT`/`REVOKE`/`DENY`, 28 caller-verified stored procedures, and a strict GUI role router (`router.py`). |
| **4** | Implement Inference Control | Query Set Size Control (`HAVING COUNT(DISTINCT Student_Key) >= 3`) in restricted views and statistical procedures, plus strict exclusion of grade statistics from TAs and Students. |
| **5** | Apply Flow Control (+2 Bonus) | Database downflow blocking (`usp_PreventDownflow`, `usp_TransferClassifiedData`), 7 declassification-blocking triggers across all classified tables, and GUI copy/paste/export/print blocking (`flow_guard.py`) with live visual `[BLOCKED]` alerts and clipboard wiping. |
| **6** | Implement Multilevel Security / Bell–LaPadula (+1 Bonus) | 4-level security lattice (`0` Public → `3` Top Secret), RBAC-scoped MLS views enforcing **No Read Up (NRU)**, and **No Write Down (NWD)** enforced via `usp_EnforceNoWriteDown`, `trg_COURSE_NoWriteDown`, and `trg_STUDENT_NoWriteDown`. |
| **7** | Secure all sensitive data using encryption | 3-tier SQL Server cryptography (`DMK` → `SRMS_Cert` → `SRMS_AES_Key` `AES_256`) using `EncryptByKey()` / `DecryptByKey()` plus `SHA2_256` hashing for login authentication. |
| **8** | Implement Part B Role Upgrade Workflow (10 Marks) | Self-service `Request Role Upgrade` form (`Student`/`TA` → `Pending` in `ROLE_REQUESTS`) and Admin `Pending Role Requests` dashboard (`Approve`/`Deny`) with atomic `USERS` + SQL Role updates. |

---

## 2. System & Security Architecture

### 2.1 Three-Tier Defense-in-Depth Architecture

```mermaid
flowchart TD
    subgraph UI["Presentation Layer — gui/srms/ui/"]
        Login["login.py (Auth + Clearance Detection)"]
        Router["router.py (Strict Role -> Tabs Matrix)"]
        Screens["9 Domain Screens (Profile, Grades, Attendance, Users, Requests, Stats, Lab)"]
        Guard["core/flow_guard.py (Block Copy/Paste/Export/Print + Clipboard Wipe)"]
    end

    subgraph Core["Core / Data Access Layer — gui/srms/core/"]
        Session["session.py & config.py"]
        DB["database.py (Sole pyodbc Module — Non-Pooled Session + EXECUTE AS USER + Parameterized EXEC SP Only)"]
    end

    subgraph SQL["SQL Server Security Layer — database/ (SRMS)"]
        Roles["5 SQL Roles + GRANT / REVOKE / DENY (07)"]
        SPs["28 AS CALLER SPs + 11 Isolated *_Internal OWNER Helpers (06)"]
        Views["RBAC-Scoped MLS Views & Inference Control Views (04)"]
        AES["DMK -> SRMS_Cert -> SRMS_AES_Key AES-256 (01)"]
        Tables["11 Classified Tables + SECURITY_AUDIT_LOG (02)"]
        Triggers["7 PreventDownflow Triggers + 2 No Write Down Triggers (05)"]
    end

    Login --> DB
    Session -.-> Router
    Router --> Screens
    Screens --> Guard
    Screens --> DB
    DB -->|"EXEC dbo.usp_*"| Roles
    Roles --> SPs
    SPs --> Views
    SPs --> AES
    SPs --> Tables
    Tables --> Triggers
```

### 2.2 Anti-Spoofing Session Verification Pattern

A subtle vulnerability in SQL Server applications arises when stored procedures are declared `WITH EXECUTE AS OWNER`: inside the procedure, `USER_NAME()` switches to `'dbo'`, defeating any check comparing `SESSION_CONTEXT(N'User_ID')` against the real caller.

SRMS completely eliminates this vulnerability using a **Caller-Verified Wrapper + Ownership Chaining** pattern:

1. On login, `database.py` opens a dedicated non-pooled connection (`pyodbc.pooling = False`), executes `EXECUTE AS USER = N'<username>'` (strictly whitelisted via regex), and calls `dbo.usp_LoginUser`.
2. **All 28 public `usp_*` procedures run `AS CALLER`** (no `WITH EXECUTE AS OWNER`). Inside every procedure, `dbo.fn_GetVerifiedUserID()` inspects the real SQL Server `USER_NAME()` (e.g., `stud1`, `guest1`) and verifies that its `SHA2_256` hash matches the `User_ID` stored in `SESSION_CONTEXT(N'User_ID')`.
3. If an attacker (e.g., `guest1`) manually executes `EXEC sys.sp_set_session_context @key = N'User_ID', @value = 1;` to impersonate `admin1`, `fn_GetVerifiedUserID()` detects the mismatch (`guest1 ≠ admin1`), returns `NULL`, and the procedure immediately throws **`50001: Authentication Error: Valid user session not found`**.
4. Only the **11 privileged operations** requiring `OPEN SYMMETRIC KEY` or dynamic user/role DDL delegate to paired `*_Internal` procedures (`WITH EXECUTE AS OWNER`). **Zero roles are granted `EXECUTE` on any `*_Internal` procedure** — they are reachable strictly via SQL Server Ownership Chaining *after* the public caller wrapper has authenticated and authorized the caller.

### 2.3 Modular Codebase Organization

| Layer | Folder / Files | Responsibility |
|---|---|---|
| **Database Build** | `database/01_*.sql` → `07_*.sql` + `build_all.sql` | Modular DDL, encryption hierarchy, encrypted seed data, views, triggers, stored procedures, and RBAC permissions; `build_all.sql` runs `01`–`07` in one click without polluting data. |
| **Database Tests** | `database/08_verification_tests.sql` | 9 automated test suites covering encryption, anti-spoofing, RBAC, MLS, Flow Control, Inference Control, and Part B (every mutating test wrapped in `BEGIN TRAN ... ROLLBACK`). |
| **GUI Core** | `gui/srms/core/` (`config.py`, `database.py`, `session.py`, `flow_guard.py`) | INI configuration loading, dedicated `pyodbc` execution & error translation, in-memory session state, and GUI copy/export blocking. |
| **GUI Presentation** | `gui/srms/ui/` (`app.py`, `router.py`, `components/`, `screens/`) | Main window shell, role-to-tab RBAC routing, reusable widgets (`ClassBanner`, `DataTable`, `ProcScreen`, `FormDialog`), and 9 domain-specific screens. |

---

## 3. Database Schema & Data Dictionary

### 3.1 Entity-Relationship Overview

```mermaid
erDiagram
    STUDENT ||--o| USERS : "linked_account (Student_Key)"
    INSTRUCTOR ||--o| USERS : "linked_account (Instructor_ID)"
    STUDENT ||--o{ STUDENT_COURSE : "enrolls_in"
    COURSE ||--o{ STUDENT_COURSE : "has_enrolled"
    USERS ||--o{ COURSE_TA : "assigned_as_TA"
    COURSE ||--o{ COURSE_TA : "assisted_by"
    USERS ||--o{ COURSE_INSTRUCTOR : "teaches"
    COURSE ||--o{ COURSE_INSTRUCTOR : "taught_by"
    STUDENT ||--o{ GRADES : "receives"
    COURSE ||--o{ GRADES : "evaluated_in"
    STUDENT ||--o{ ATTENDANCE : "tracked_in"
    COURSE ||--o{ ATTENDANCE : "recorded_for"
    USERS ||--o{ ROLE_REQUESTS : "submits"
    USERS ||--o{ ROLE_REQUESTS : "reviews"
    USERS ||--o{ SECURITY_AUDIT_LOG : "audited_actor"
```

### 3.2 Table-by-Table Data Dictionary

#### 3.2.1 `dbo.STUDENT` — Classification: `1 (Confidential)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `Student_Key` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Surrogate PK preserving FK integrity |
| `Student_Number_Encrypted` | `VARBINARY(256)` | `NOT NULL` | **AES-256 Encrypted** (`EncryptByKey`) |
| `Full_Name` | `NVARCHAR(100)` | `NOT NULL` | Confidential |
| `Email` | `NVARCHAR(100)` | `NOT NULL, UNIQUE` | Confidential |
| `Phone_Encrypted` | `VARBINARY(256)` | `NULL` | **AES-256 Encrypted** (`EncryptByKey`) |
| `DOB` | `DATE` | `NOT NULL` | Confidential |
| `Department` | `NVARCHAR(50)` | `NOT NULL` | Unclassified (used in Inference Control) |
| `Clearance_Level` | `INT` | `NOT NULL DEFAULT 1, CHECK (0..3)` | Subject MLS Clearance |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 1, CHECK (0..3)` | Object MLS Classification |

#### 3.2.2 `dbo.INSTRUCTOR` — Classification: `1 (Confidential)` | Subject Clearance: `2 (Secret)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `Instructor_ID` | `INT` | `PRIMARY KEY` | Confidential |
| `Full_Name` | `NVARCHAR(100)` | `NOT NULL` | Confidential |
| `Email` | `NVARCHAR(100)` | `NOT NULL, UNIQUE` | Confidential |
| `Clearance_Level` | `INT` | `NOT NULL DEFAULT 2, CHECK (0..3)` | Subject MLS Clearance (Secret) |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 1, CHECK (0..3)` | Object MLS Classification |

#### 3.2.3 `dbo.COURSE` — Classification: `0 (Unclassified / Public)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `Course_ID` | `INT` | `PRIMARY KEY` | Public |
| `Course_Name` | `NVARCHAR(100)` | `NOT NULL` | Unclassified |
| `Description` | `NVARCHAR(MAX)` | `NULL` | Unclassified (non-Guest via `usp_GetCourseDetails`) |
| `Public_Info` | `NVARCHAR(MAX)` | `NULL` | **Visible to Guest** via `vw_PublicCourseInfo` |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 0, CHECK (0..3)` | Object MLS Classification |

#### 3.2.4 `dbo.GRADES` — Classification: `2 (Secret)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `Grade_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Secret |
| `Student_Key` | `INT` | `NOT NULL, FK → STUDENT` | Links to student whose ID is AES-encrypted |
| `Course_ID` | `INT` | `NOT NULL, FK → COURSE, UQ(Student_Key, Course_ID)` | Secret |
| `Grade_Value_Encrypted` | `VARBINARY(256)` | `NOT NULL` | **AES-256 Encrypted** (`EncryptByKey`) |
| `Date_Entered` | `DATETIME2(0)` | `NOT NULL DEFAULT SYSDATETIME()` | **Instructor/Admin only** (hidden from Students) |
| `Is_Published` | `BIT` | `NOT NULL DEFAULT 0` | Controls student published-grade visibility |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 2, CHECK (0..3)` | Object MLS Classification (Secret) |

#### 3.2.5 `dbo.ATTENDANCE` — Classification: `1 (Confidential)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `Attendance_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Confidential |
| `Student_Key` | `INT` | `NOT NULL, FK → STUDENT` | Confidential |
| `Course_ID` | `INT` | `NOT NULL, FK → COURSE` | Confidential |
| `Status` | `BIT` | `NOT NULL` | `1 = Present`, `0 = Absent` |
| `Date_Recorded` | `DATETIME2(0)` | `NOT NULL DEFAULT SYSDATETIME()` | Confidential |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 1, CHECK (0..3)` | Confidential (reconciled for TA/Student NRU) |

#### 3.2.6 `dbo.USERS` — Classification: `3 (Top Secret)`
| Column | Type | Constraints | Security / Classification |
|---|---|---|---|
| `User_ID` | `INT IDENTITY(1,1)` | `PRIMARY KEY` | Internal identifier |
| `Username_Encrypted` | `VARBINARY(256)` | `NOT NULL` | **AES-256 Encrypted** |
| `Username_Hash` | `VARBINARY(64)` | `NOT NULL, UNIQUE` | **SHA2_256 Hash** (indexed login lookup) |
| `Password_Encrypted` | `VARBINARY(256)` | `NOT NULL` | **AES-256 Encrypted** (Section 4.5) |
| `Password_Hash` | `VARBINARY(64)` | `NOT NULL` | **SHA2_256 Hash** (Section 5.1 secure login) |
| `Full_Name`, `Email` | `NVARCHAR(100)` | `NULL` | Account profile fields |
| `User_Role` | `NVARCHAR(20)` | `CHECK (Admin, Instructor, TA, Student, Guest)` | Enforces RBAC role |
| `Clearance_Level` | `INT` | `CK_USERS_Role_Clearance` | Strictly bound to role (`0`–`3`) |
| `Classification_Level` | `TINYINT` | `NOT NULL DEFAULT 3` | Top Secret |
| `Student_Key`, `Instructor_ID` | `INT` | `FK`, `CK_USERS_Entity`, Filtered Unique Indexes | Ensures strict 1-to-1 entity linkage |

#### 3.2.7 Bridge & Governance Tables
- **`dbo.STUDENT_COURSE` (Confidential = 1)**: `(Student_Key, Course_ID)` composite PK, `Enrollment_Date`, `Is_Active`. Scopes course enrollments and Inference Control counts.
- **`dbo.COURSE_TA` (Confidential = 1)**: `(TA_User_ID, Course_ID)` composite PK, `Assigned_Date`. Enforces Section 5.4 so TAs see **only** students and attendance in their assigned courses.
- **`dbo.COURSE_INSTRUCTOR` (Confidential = 1)**: `(Instructor_User_ID, Course_ID)` composite PK, `Assigned_Date`. Scopes Instructors to their assigned courses.
- **`dbo.ROLE_REQUESTS` (Top Secret = 3 — Part B)**: `Request_ID`, `User_ID (FK)`, `Username_Encrypted`, `Current_Role`, `Requested_Role`, `Reason`, `Comments`, `Date_Submitted`, `Status` (`Pending`/`Approved`/`Denied`), `Reviewed_By_User_ID (FK)`, `Reviewed_At`, `Classification_Level`.
- **`dbo.SECURITY_AUDIT_LOG` (Top Secret = 3)**: `Audit_ID`, `User_ID`, `Action_Type` (`NO_WRITE_DOWN`, `FLOW_CONTROL`, `DATA_TRANSFER`, `TRUSTED_SUBJECT_WRITE`), `Source_Object`, `Target_Object`, `Outcome`, `Details`, `Logged_At`, `Classification_Level`.

### 3.3 Key Design Decisions (Engineering Justifications)
1. **Surrogate `Student_Key` + AES-256 `Student_Number_Encrypted`**: SQL Server's `EncryptByKey()` uses a random initialization vector (non-deterministic ciphertext), meaning encrypted columns cannot participate directly in SQL `PRIMARY KEY` / `FOREIGN KEY` joins. Using an internal surrogate `Student_Key` maintains relational integrity while the actual Student ID (`1001`–`1004`) remains AES-256 encrypted at rest.
2. **Dual AES-256 + SHA-256 on Credentials**: Section 4.5 mandates `EncryptByKey()` on Passwords and Usernames, while Section 5.1 mandates hashing for secure login. Storing both satisfies every rubric criterion while enabling fast unique-indexed lookups on `Username_Hash`.
3. **`ATTENDANCE` Classification (`1 = Confidential`) & Trusted Subjects**: Because Students and TAs hold `Clearance_Level = 1 (Confidential)` and must view/manage attendance (Sections 5.4 & 5.5), classifying `ATTENDANCE` at Level 1 satisfies Bell–LaPadula **No Read Up** without contradiction. When higher-clearance `Instructor` (`2`) or `Admin` (`3`) roles modify attendance (or Instructor edits own `INSTRUCTOR` profile), they act as **audited Bell–LaPadula Trusted Subjects**, with every operation recorded in `SECURITY_AUDIT_LOG`.
4. **Published Grades Controlled Declassification**: Reconciles the Security Matrix (`Student: View grades ✖`) with Section 5.5 (`Student GUI: View published grades`) via `vw_StudentPublishedGrades` — exposing only rows where `Is_Published = 1` for the logged-in student and withholding the Instructor-only `Date_Entered` column.

---

## 4. Deep Dive: The Five Security Models (+3 Bonus)

### 4.1 Access Control — RBAC (2 Marks)

#### SQL Roles & Least-Privilege Policy (`07_roles_and_permissions.sql`)
- 5 roles (`Admin`, `Instructor`, `TA`, `Student`, `GuestRole`) mapped to 10 `WITHOUT LOGIN` demo users (`admin1`, `inst1`, `inst2`, `ta1`, `ta2`, `stud1`–`stud4`, `guest1`).
- Explicit `REVOKE` and `DENY SELECT, INSERT, UPDATE, DELETE` block direct table queries for all non-Admin roles.
- Explicit `DENY EXECUTE` blocks unauthorized stored procedures per role (e.g., `usp_GetMyAssignedCourseGrades` and `usp_GetCourseGradeStatistics` denied to `TA`, `Student`, `GuestRole`).

#### Complete Verified RBAC Security Matrix (16 Operations × 5 Roles)

| Capability / Operation | Admin `(Lvl 3)` | Instructor `(Lvl 2)` | TA `(Lvl 1)` | Student `(Lvl 1)` | Guest `(Lvl 0)` |
|---|:---:|:---:|:---:|:---:|:---:|
| **View own profile** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Edit own profile** | ✅ | ✅ | ✅ | ❌ | ❌ |
| **View grades** | ✅ *(All)* | ✅ *(Assigned)* | ❌ | ✅ *(Published Own Only)* | ❌ |
| **Edit / enter grades** | ✅ *(All)* | ✅ *(Assigned)* | ❌ | ❌ | ❌ |
| **View attendance** | ✅ *(All)* | ✅ *(Assigned)* | ✅ *(Assigned)* | ✅ *(Own Only)* | ❌ |
| **Edit / manage attendance** | ✅ *(All)* | ✅ *(Assigned)* | ✅ *(Assigned)* | ❌ | ❌ |
| **Manage users & assign roles** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **View public course info** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **View full course details** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **View student records** | ✅ *(All)* | ✅ *(Assigned)* | ✅ *(Assigned)* | ✅ *(Own Only)* | ❌ |
| **Attendance & dept stats (`>= 3`)** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Grade statistics (`>= 3`)** | ✅ *(All)* | ✅ *(Assigned)* | ❌ | ❌ | ❌ |
| **MLS Read / NWD / Flow checks** | ✅ | ✅ | ✅ | ✅ | ❌ *(GUI)* / ✅ *(Lvl 0 SQL)* |
| **Transfer classified data *(Flow)*** | ✅ | ✅ | ✅ | ❌ | ❌ |
| **Submit role upgrade request *(Part B)*** | ❌ | ❌ | ✅ *(→ Instructor)* | ✅ *(→ TA / Instructor)* | ❌ |
| **Approve / deny role requests *(Part B)*** | ✅ | ❌ | ❌ | ❌ | ❌ |

> **[Figure 1 — Screenshot Placeholder: SSMS Object Explorer showing the 5 SQL Roles, 10 Users, and Stored Procedures]**

---

### 4.2 Inference Control (2 Marks)

Inference Control prevents users from deducing individual records from aggregate queries (`COUNT`, `AVG`) over small populations:

- **Restricted Views**: `dbo.vw_Restricted_CourseStats` and `dbo.vw_Restricted_DepartmentStats` include `HAVING COUNT(DISTINCT Student_Key) >= 3`, guaranteeing no aggregate row is ever returned for a group smaller than 3.
- **Explicit Refusal Procedures**: `usp_GetCourseStats`, `usp_GetDepartmentStats`, and `usp_GetCourseGradeStatistics` explicitly count active group membership before returning data and raise `THROW 50032 / 50034 / 50035: Inference Control Violation` when `< 3`.
- **Pre-Seeded Demo Scenarios**:
  - **Course `101` (Database Security)**: 4 students → **Allowed**
  - **Course `102` (Data Mining)**: 2 students → **Blocked**
  - **Department `Data Science`**: 3 students → **Allowed**
  - **Department `Cyber Security`**: 1 student → **Blocked**

> **[Figure 2 — Screenshot Placeholder: GUI Statistics Tab showing Course 101 Allowed vs. Course 102 Blocked Dialog]**

---

### 4.3 Flow Control (2 Marks + 2 Bonus Marks)

1. **Prevent Downflow Procedures**:
   - `dbo.usp_PreventDownflow (@Source_Table, @Target_Table)` resolves both table classifications via `dbo.fn_GetTableClassification()`. It enforces **NRU** (`@Clearance >= @SrcClass`) and **No Downflow** (`@TgtClass >= @SrcClass`), blocking transfers such as `USERS (3) → COURSE (0)` or `GRADES (2) → STUDENT (1)` and recording every attempt in `SECURITY_AUDIT_LOG`.
   - `dbo.usp_TransferClassifiedData` delegates validation to `usp_PreventDownflow` before logging a completed transfer.
2. **Declassification Triggers (`05_triggers_flow_and_nwd.sql`)**:
   - `AFTER UPDATE` triggers on **all 7 classified tables** (`trg_GRADES_PreventDownflow`, `trg_ATTENDANCE_PreventDownflow`, `trg_ROLE_REQUESTS_PreventDownflow`, `trg_USERS_PreventDownflow`, `trg_SECURITY_AUDIT_LOG_PreventDownflow`, `trg_STUDENT_PreventDownflow`, `trg_INSTRUCTOR_PreventDownflow`) roll back any `UPDATE` attempting to reduce `Classification_Level`.
3. **GUI Flow Restrictions — Bonus +2 (`gui/srms/core/flow_guard.py`)**:
   - **Block Export (`+1 Bonus`)**: No export, download, save, or print functionality exists anywhere in the app; `Ctrl+S` and `Ctrl+P` are intercepted globally (`return "break"`).
   - **Disable Copy/Paste (`+1 Bonus`)**: On all Secret (`2`) and Top Secret (`3`) screens (`Grades`, `Manage Users`, `Pending Role Requests`, `Grade Statistics`, and `Security Lab` output table), `flow_guard.protect()` intercepts `Ctrl+C`, `Ctrl+X`, `Ctrl+V`, `Ctrl+A`, `Ctrl+Insert`, `Shift+Insert`, `Shift+Delete`, virtual `<<Copy>>`/`<<Cut>>`/`<<Paste>>`, right/middle-click context menus, and mouse drag-selection.
   - **Live Visual Feedback & Memory Hygiene**: Any blocked shortcut flashes a red **`[BLOCKED]`** warning directly in the screen's `ClassBanner`, and switching tabs or logging out clears displayed rows and wipes the OS clipboard via `clear_clipboard()`.

> **[Figure 3 — Screenshot Placeholder: Security Lab Blocking `GRADES → COURSE` Downflow & Grades Screen Showing `[BLOCKED]` Copy/Export Banner]**

---

### 4.4 Multilevel Security — Bell–LaPadula (2 Marks + 1 Bonus Mark)

1. **No Read Up (Simple Security Property)**:
   - `dbo.usp_MLS_ReadByClassification (@TargetLevel)` blocks any read where `@Clearance < @TargetLevel` with `THROW 50071: MLS No Read Up (NRU) Violation`.
   - Classification views (`vw_MLS_Courses`, `vw_MLS_Students`, `vw_MLS_Grades`, `vw_MLS_RoleRequests`) enforce `Object.Classification_Level <= User.Clearance_Level` **combined with RBAC row-scoping** so no user can ever inspect unauthorized peer records even at their own clearance level.
2. **No Write Down (`*`-Property — `+1 Bonus`)**:
   - `dbo.usp_EnforceNoWriteDown (@Target_Table)` checks `@Clearance <= @TargetClass`. Attempting to write from Instructor (`2`) into `STUDENT (1)` or `COURSE (0)` is blocked (`THROW 50042: MLS No Write Down (NWD) Violation`) and logged in `SECURITY_AUDIT_LOG`.
   - Enforced directly in write workflows (`usp_EditOwnProfile`, `usp_SaveAttendanceForAssignedCourse`, `usp_SaveGradeForAssignedCourse`, `usp_AdminManageUsers`) and at table level via `trg_COURSE_NoWriteDown` and `trg_STUDENT_NoWriteDown`.

> **[Figure 4 — Screenshot Placeholder: Security Lab Demonstrating NRU Block (Student Reading Level 2) and NWD Block (Instructor Writing to `STUDENT`)]**

---

### 4.5 Encryption at Rest (2 Marks)

- **Key Hierarchy (`01_create_database_and_encryption.sql`)**:
  ```text
  Database Master Key (SRMS_MasterKey@2026!)
      └── Certificate: SRMS_Cert
              └── Symmetric Key: SRMS_AES_Key (Algorithm = AES_256)
  ```
- **SQL Functions Used**: `EncryptByKey(Key_GUID(N'SRMS_AES_Key'), ...)` on write; `DecryptByKey(...)` strictly inside authenticated `*_Internal` stored procedures on read; `HASHBYTES('SHA2_256', ...)` for login credential verification.
- **Zero Key Exposure**: Neither `gui/` nor any non-`dbo` SQL user has `CONTROL` on `SRMS_Cert` or `REFERENCES` on `SRMS_AES_Key`.

> **[Figure 5 — Screenshot Placeholder: SSMS Output of `08_verification_tests.sql` Test 1 Showing Raw Ciphertext (`0x00...`) Alongside `DecryptByKey()` Plaintext]**

---

## 5. Desktop GUI Application & Role-Based Screens (4 Marks)

| Screen / Role | Requirements Covered | Key Features & Security Controls |
|---|---|---|
| **Login Form** (`login.py`) | Section 5.1 | Username/password authentication via `usp_LoginUser` (`SHA2_256` + AES username match), automatic role & clearance detection, generic auth failure messages (`show_technical_errors = false`), password field cleared immediately after submit. |
| **Admin GUI** | Section 5.2 + Part B | Tabs: `My Profile`, `Manage Users` (LIST, CREATE with strict username regex validation, UPDATE_ROLE), `Pending Role Requests` (Approve/Deny), `Grades`, `Attendance`, `Public Courses`, `Course Details`, `Statistics` (incl. Grades), `Security Lab`. Top Secret panels protected by `flow_guard`. |
| **Instructor GUI** | Section 5.3 | Tabs: `My Profile`, `Grades` (Secret — enter/edit/publish grades for assigned courses, copy/export blocked), `Attendance` (assigned courses), `Public Courses`, `Course Details`, `Statistics` (incl. assigned course Grades), `Security Lab`. |
| **TA GUI** | Section 5.4 + Part B | Tabs: `My Profile`, `My Students` (assigned courses only), `Attendance` (toggle Present/Absent & add records for assigned courses), `Public Courses`, `Course Details`, `Statistics` (**no Grades sub-tab**), `Request Role Upgrade` (`→ Instructor`), `Security Lab`. **Zero access to grades.** |
| **Student GUI** | Section 5.5 + Part B | Tabs: `My Profile` (read-only, AES-decrypted Student ID & Phone), `My Attendance` (own only), `My Published Grades` (published only, no `Date_Entered`), `Public Courses`, `Course Details`, `Statistics` (attendance/dept only), `Request Role Upgrade` (`→ TA / Instructor`), `Security Lab`. |
| **Guest GUI** | Section 5.6 | Single tab only: **`Public Courses`** (`Course_ID`, `Course_Name`, `Public_Info`). Complete isolation from all other features. |

> **[Figure 6 — Screenshot Placeholder: Login Screen & Guest GUI (Public Courses Only)]**  
> **[Figure 7 — Screenshot Placeholder: Student GUI (Own Profile & Published Grades) & TA GUI (Assigned Students, No Grades Tab)]**  
> **[Figure 8 — Screenshot Placeholder: Admin Manage Users Screen (Top Secret Banner)]**

---

## 6. Part B: Role Upgrade Request Workflow (10 Marks)

```mermaid
sequenceDiagram
    actor User as Student / TA
    participant ReqUI as Request Role Upgrade Tab
    participant DB as SQL Server (ROLE_REQUESTS & USERS)
    actor Admin as Admin Pending Requests Tab

    User->>ReqUI: Choose Target Role + Reason + Optional Comments
    ReqUI->>DB: EXEC dbo.usp_SubmitRoleRequest
    DB-->>ReqUI: Inserted with Status='Pending' (User role unchanged)
    Admin->>DB: EXEC dbo.usp_Admin_GetPendingRoleRequests
    DB-->>Admin: Displays Username, Current_Role, Requested_Role, Reason, Date_Submitted, Status
    alt Approve
        Admin->>DB: EXEC dbo.usp_Admin_ReviewRoleRequest (@Decision='Approve')
        DB->>DB: Atomic Transaction: Update USERS.User_Role + Clearance + Entity Link + SQL ALTER ROLE + Status='Approved'
    else Deny
        Admin->>DB: EXEC dbo.usp_Admin_ReviewRoleRequest (@Decision='Deny')
        DB->>DB: Update Status='Denied' ONLY (User role unchanged)
    end
```

### Enforced Safeguards
- **No Self-Escalation**: `usp_SubmitRoleRequest` inserts strictly into `dbo.ROLE_REQUESTS` with `Status = N'Pending'` and never modifies `dbo.USERS`.
- **Validation Rules**: Blocks empty justification, duplicate pending requests per user, downgrades/same-role requests (`fn_RoleRank`), and direct self-service requests to `Admin`.
- **Atomic Role Transition on Approval**: `usp_Admin_ReviewRoleRequest_Internal` runs inside a single transaction updating `USERS.User_Role`, `Clearance_Level`, entity references (preserving `USERS.Full_Name` when promoting TA → Instructor), SQL Server role membership (`ALTER ROLE DROP/ADD MEMBER`), and `ROLE_REQUESTS.Status = 'Approved'`.

> **[Figure 9 — Screenshot Placeholder: Student Submitting Role Upgrade Request (`Status: Pending`)]**  
> **[Figure 10 — Screenshot Placeholder: Admin Pending Role Requests Dashboard Before & After Approve / Deny]**

---

## 7. Comprehensive Test Cases & Verification Suite

All 25 test cases below are verified via [`database/08_verification_tests.sql`](database/08_verification_tests.sql) and live GUI walkthroughs:

| TC ID | Security Model | Actor | Test Action | Expected Outcome | Status |
|---|---|---|---|---|---|
| **RBAC-01** | Access Control | `guest1` | Login via GUI | Sees **only** `Public Courses` tab. | PASS |
| **RBAC-02** | Access Control | `guest1` | `SELECT * FROM dbo.COURSE` in SSMS | Blocked by SQL `DENY SELECT`. | PASS |
| **RBAC-03** | Access Control | `stud1` | Call `usp_EditOwnProfile` | Blocked (`RBAC Violation` + SQL `DENY EXECUTE`). | PASS |
| **RBAC-04** | Access Control | `ta1` | Call `usp_GetMyAssignedCourseGrades` | Blocked (`RBAC Violation` + SQL `DENY EXECUTE`). | PASS |
| **RBAC-05** | Access Control | `ta1` | Call `usp_GetCourseGradeStatistics` | Blocked (`No access to grades`). | PASS |
| **RBAC-06** | Anti-Spoofing | `guest1` | Set `SESSION_CONTEXT('User_ID') = 1` & call `usp_MLS_ReadByClassification 3` | Blocked (`Authentication Error`) by `fn_GetVerifiedUserID()`. | PASS |
| **INF-01** | Inference Control | `ta1` | `usp_GetCourseStats @Course_ID = 101` (4 students) | Allowed — returns aggregate attendance rate. | PASS |
| **INF-02** | Inference Control | `ta1` | `usp_GetCourseStats @Course_ID = 102` (2 students) | Blocked (`Inference Control Violation: < 3`). | PASS |
| **INF-03** | Inference Control | `stud1` | `usp_GetDepartmentStats N'Data Science'` (3 students) | Allowed — returns department statistics. | PASS |
| **INF-04** | Inference Control | `stud1` | `usp_GetDepartmentStats N'Cyber Security'` (1 student) | Blocked (`Inference Control Violation: < 3`). | PASS |
| **FLOW-01** | Flow Control | `inst1` | Transfer `STUDENT (1)` → `GRADES (2)` | Allowed (upward flow) & logged in `SECURITY_AUDIT_LOG`. | PASS |
| **FLOW-02** | Flow Control | `inst1` | Transfer `GRADES (2)` → `COURSE (0)` | Blocked (`Flow Control Violation: Downflow blocked`). | PASS |
| **FLOW-03** | Flow Control | `dbo` | `UPDATE GRADES SET Classification_Level = 0` & `UPDATE USERS SET Classification_Level = 1` | Rolled back by `trg_GRADES_PreventDownflow` & `trg_USERS_PreventDownflow`. | PASS |
| **FLOW-04** | Flow Bonus (+2) | `inst1` | Press `Ctrl+C`, `Ctrl+S`, `Ctrl+P`, right-click on `Grades` | Blocked — banner flashes `[BLOCKED]`; Notepad paste is empty. | PASS |
| **MLS-01** | MLS (NRU) | `stud1` | `usp_MLS_ReadByClassification @TargetLevel = 1` | Allowed — returns **only** `stud1`'s own row (RBAC + MLS scoped). | PASS |
| **MLS-02** | MLS (NRU) | `stud1` | `usp_MLS_ReadByClassification @TargetLevel = 2` | Blocked (`MLS No Read Up Violation`). | PASS |
| **MLS-03** | MLS (NWD +1) | `inst1` | `usp_EnforceNoWriteDown N'STUDENT'` | Blocked (`MLS No Write Down Violation`) & logged. | PASS |
| **MLS-04** | MLS (NRU) | `admin1` | `usp_MLS_ReadByClassification @TargetLevel = 3` | Allowed — returns Top Secret `ROLE_REQUESTS` metadata. | PASS |
| **ENC-01** | Encryption | `dbo` | `SELECT` raw encrypted columns without opening key | Returns unreadable binary ciphertext (`0x00...`). | PASS |
| **ENC-02** | Encryption | `dbo` | Run Test 1 with `OPEN SYMMETRIC KEY` & `DecryptByKey()` | Accurately decrypts Student IDs, Phones, Usernames, and Grades. | PASS |
| **ENC-03** | Encryption | `stud1` | Login with wrong password vs. valid password | Wrong password rejected generically; valid login succeeds via `SHA2_256`. | PASS |
| **PARTB-01** | Part B | `stud2` | Submit Role Upgrade Request (`Student → TA`) | Saved as `Pending`; `stud2` remains `Student`. | PASS |
| **PARTB-02** | Part B | `stud1` | Submit duplicate request while one is `Pending` | Blocked (`Validation Error: already have a pending request`). | PASS |
| **PARTB-03** | Part B | `admin1` | Click **Approve** on `stud2`'s request | Status → `Approved`; `USERS.User_Role` & SQL role updated to `TA`. | PASS |
| **PARTB-04** | Part B | `admin1` | Click **Deny** on `stud1`'s request | Status → `Denied`; `stud1` remains `Student`. | PASS |

---

## 8. Viva Defense Q&A Guide

| Likely Viva Question | Authoritative Answer |
|---|---|
| **1. Why not encrypt `Student_ID` directly as the Primary Key?** | SQL Server's `EncryptByKey()` adds a random IV per encryption call (non-deterministic), so identical plaintexts produce different ciphertexts and cannot be used in FK joins. Using a surrogate `Student_Key` preserves relational integrity while `Student_Number_Encrypted` stays AES-256 encrypted at rest. |
| **2. Why do you store BOTH `Password_Encrypted` and `Password_Hash`?** | Section 4.5 requires `EncryptByKey()` on passwords, while Section 5.1 requires hashing for login authentication. Storing `Password_Hash` (`SHA2_256`) enables secure hash comparison at login without decrypting passwords, while `Password_Encrypted` satisfies the AES-at-rest requirement. |
| **3. How do you stop a user from forging `SESSION_CONTEXT('User_ID')`?** | Every public stored procedure runs `AS CALLER` (never `WITH EXECUTE AS OWNER`), so `USER_NAME()` inside `fn_GetVerifiedUserID()` always returns the true impersonated database user (`stud1`, `guest1`). If `SESSION_CONTEXT('User_ID')` does not match the hashed `USER_NAME()`, the call is immediately rejected. |
| **4. If public SPs run `AS CALLER` and tables have `DENY SELECT`, how do SPs still read data?** | Through **SQL Server Ownership Chaining**: because both the stored procedures (`dbo.usp_*`) and tables (`dbo.*`) are owned by `dbo`, SQL Server checks permission only on the procedure, not the underlying tables. Only `OPEN SYMMETRIC KEY` and dynamic DDL require `WITH EXECUTE AS OWNER` — isolated inside un-granted `*_Internal` helpers. |
| **5. Why is `ATTENDANCE` set to Confidential (1) instead of Secret (2)?** | Under strict Bell–LaPadula No Read Up, Students and TAs (Clearance 1) could not view or manage attendance if the table were Level 2. Setting `ATTENDANCE` to Level 1 satisfies NRU cleanly, while Instructor/Admin writes are governed and logged as **Trusted Subject** operations in `SECURITY_AUDIT_LOG`. |
| **6. How can a Student view published grades without breaking MLS (`GRADES = Secret`)?** | Through controlled declassification in `vw_StudentPublishedGrades`: once an Instructor sets `Is_Published = 1`, the view exposes only that student's own grade value (never `Date_Entered`) at effective level `Confidential (1)`. |
| **7. What guarantees a Student cannot self-upgrade in Part B?** | `usp_SubmitRoleRequest` only inserts a `Pending` row into `ROLE_REQUESTS` and never touches `USERS`. Only `usp_Admin_ReviewRoleRequest` (explicitly `DENY EXECUTE` to all non-Admin roles) can update `USERS.User_Role` and SQL Server role membership inside an atomic transaction. |
| **8. How does GUI Copy/Paste & Export Blocking work (Bonus +2)?** | `flow_guard.py` binds all clipboard, export, print, right-click, and drag events on Secret/Top Secret widgets to return `"break"`, flashes an immediate `[BLOCKED]` alert in `ClassBanner`, sets `exportselection=False`, and wipes the OS clipboard whenever the user leaves the tab or logs out. |
