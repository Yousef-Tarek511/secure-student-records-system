<div align="center">

# 🔐 Secure Student Records Management System (SRMS)

### *Defense-in-Depth Academic Records Platform with SQL Server Security & Python Desktop GUI*

[![SQL Server](https://img.shields.io/badge/Database-Microsoft%20SQL%20Server-CC2927?style=for-the-badge&logo=microsoftsqlserver&logoColor=white)](database/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](gui/)
[![GUI](https://img.shields.io/badge/GUI-Tkinter%20%2B%20pyodbc-0F766E?style=for-the-badge)](gui/srms/)
[![Encryption](https://img.shields.io/badge/Encryption-AES--256%20%2B%20SHA--256-7C3AED?style=for-the-badge)](database/01_create_database_and_encryption.sql)
[![MLS](https://img.shields.io/badge/MLS-Bell%E2%80%93LaPadula-1D4ED8?style=for-the-badge)](database/04_views_and_mls.sql)
[![Course](https://img.shields.io/badge/Database%20Security-Fall%202025-111827?style=for-the-badge)](docs/specs/)

<p align="center">
  <a href="#-overview">Overview</a> •
  <a href="#-system-architecture">Architecture</a> •
  <a href="#-security-models-implemented">Security Models</a> •
  <a href="#-rbac-security-matrix">Security Matrix</a> •
  <a href="#-part-b--role-upgrade-workflow">Part B Workflow</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-documentation--deliverables">Docs</a>
</p>

</div>

---

## 📖 Overview

The **Secure Student Records Management System (SRMS)** is a full-stack database security desktop application engineered to protect sensitive academic records — student profiles, grades, attendance logs, and authentication credentials — using **strict database-enforced security policies**.

Unlike typical applications that rely solely on frontend checks, SRMS enforces **every security invariant directly inside Microsoft SQL Server** while pairing it with a cleanly layered **Python Tkinter** desktop client:

- **Zero Direct Table Access** — Non-admin database roles have explicit `DENY` on base tables; every single UI screen executes **only** parameterized stored procedures (`EXEC dbo.usp_*`).
- **Session Anti-Spoofing** — Dedicated non-pooled SQL connections impersonate each authenticated user (`EXECUTE AS USER`), and all 28 public stored procedures run `AS CALLER` so `dbo.fn_GetVerifiedUserID()` binds `SESSION_CONTEXT` strictly to the real SQL Server `USER_NAME()`.
- **Complete Security Coverage** — Implements all **5 Core Security Models** (RBAC, Inference Control, Flow Control, Bell–LaPadula MLS, AES-256 Encryption at Rest), **all 3 Bonus Mechanisms** (No Write Down, GUI Export Blocking, GUI Copy/Paste Blocking), and **Part B** (Controlled Role Upgrade Request Workflow).

> [!IMPORTANT]
> The application layer **never touches encryption keys** and **never constructs raw `SELECT/INSERT/UPDATE/DELETE` queries**. Even if the client were bypassed via SSMS, SQL Server enforces RBAC, MLS, Inference Control, Flow Control, and Encryption independently.

---

## 🏛️ System Architecture

SRMS follows a clean three-tier security architecture separating presentation, data access, and database policy enforcement:

```mermaid
flowchart TD
    subgraph UI["🖥️ Presentation Layer — gui/srms/ui/"]
        Login["login.py<br/>Auth & Clearance Detection"]
        Router["router.py<br/>Role → Tabs Security Matrix"]
        Screens["screens/ (9 Modules)<br/>Profile · Grades · Attendance · Users<br/>Requests · Statistics · Security Lab"]
        Guard["core/flow_guard.py<br/>Block Copy/Paste/Export/Print<br/>+ Live Banner Alert + Clipboard Wipe"]
    end

    subgraph Core["⚙️ Core & Data Access Layer — gui/srms/core/"]
        Session["session.py & config.py<br/>In-Memory Session & INI Loader"]
        DB["database.py (Sole pyodbc Module)<br/>Dedicated Connection · EXECUTE AS USER<br/>Parameterized EXEC dbo.usp_* Only"]
    end

    subgraph SQL["🛡️ SQL Server Security Layer — database/ (SRMS)"]
        Roles["5 SQL Roles (07)<br/>Admin · Instructor · TA · Student · GuestRole<br/>GRANT / REVOKE / DENY"]
        SPs["39 Stored Procedures (06)<br/>28 Caller-Verified (AS CALLER)<br/>11 Isolated *_Internal (EXECUTE AS OWNER)"]
        Views["Security Views (04)<br/>RBAC-Scoped MLS Views<br/>Inference Control Views (Group >= 3)"]
        AES["3-Tier Cryptography (01)<br/>DMK → SRMS_Cert → AES-256 Key<br/>EncryptByKey() / DecryptByKey() / SHA2_256"]
        Tables["11 Classified Tables (02)<br/>MLS Levels 0..3 + SECURITY_AUDIT_LOG"]
        Triggers["9 Enforcement Triggers (05)<br/>7 PreventDownflow + 2 No Write Down"]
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

---

## 🛡️ Security Models Implemented

### 1. Access Control (RBAC)
- **5 SQL Server Database Roles**: `[Admin]`, `[Instructor]`, `[TA]`, `[Student]`, and `[GuestRole]` *(named `GuestRole` to avoid collision with SQL Server's built-in `guest` principal)*.
- **Least Privilege Defense-in-Depth**: Explicit `GRANT`, `REVOKE`, and `DENY` statements in [`07_roles_and_permissions.sql`](database/07_roles_and_permissions.sql).
- **Anti-Spoofing Caller Verification**: All 28 public entry procedures run `AS CALLER` and invoke `dbo.fn_GetVerifiedUserID()`. Privileged cryptographic (`OPEN SYMMETRIC KEY`) and user/role DDL operations are isolated inside 11 non-granted `*_Internal` procedures (`WITH EXECUTE AS OWNER`) reachable exclusively through ownership chaining.
- **Role-Based GUI Routing**: [`gui/srms/ui/router.py`](gui/srms/ui/router.py) dynamically builds only the tabs permitted for the authenticated role.

### 2. Inference Control
- **Minimum Query Set Size = 3**: Enforced across both restricted views (`vw_Restricted_CourseStats`, `vw_Restricted_DepartmentStats`) and procedures (`usp_GetCourseStats`, `usp_GetDepartmentStats`, `usp_GetCourseGradeStatistics`) using `HAVING COUNT(DISTINCT Student_Key) >= 3` plus explicit size checks that raise `Inference Control Violation`.
- **Grade Confidentiality Preserved**: `usp_GetCourseGradeStatistics` is strictly restricted to `Admin` and `Instructor` (scoped to assigned courses) so TAs never gain indirect access to grades.

### 3. Flow Control *(Includes +2 Bonus)*
- **Database Downflow Prevention**: `usp_PreventDownflow` and `usp_TransferClassifiedData` verify both `Clearance >= Source_Class` (NRU) and `Target_Class >= Source_Class` (No Downflow), logging every allowed and blocked transfer into `dbo.SECURITY_AUDIT_LOG`.
- **Declassification Protection Triggers**: `AFTER UPDATE` triggers on **all 7 classified tables** (`GRADES`, `ATTENDANCE`, `ROLE_REQUESTS`, `USERS`, `SECURITY_AUDIT_LOG`, `STUDENT`, `INSTRUCTOR`) automatically roll back any attempt to downgrade `Classification_Level`.
- **GUI Export & Copy/Paste Blocking (`+2 Bonus`)**: [`gui/srms/core/flow_guard.py`](gui/srms/core/flow_guard.py) disables export/save/print (`Ctrl+S`, `Ctrl+P`), copy/cut/paste (`Ctrl+C/X/V/A`, `Ctrl+Insert`, `Shift+Insert`), right-click menus, and drag selection on all **Secret** and **Top Secret** panels, flashes an instant **`[BLOCKED]`** alert in the panel banner, and wipes the OS clipboard on tab switches and logout.

### 4. Multilevel Security — Bell–LaPadula *(Includes +1 Bonus)*
- **4-Level Security Lattice**:
  | Level | Label | Assigned Roles (Clearance) | Database Objects (Classification) |
  |:---:|---|---|---|
  | `0` | 🟢 **Unclassified (Public)** | `Guest` | `COURSE` |
  | `1` | 🟠 **Confidential** | `Student`, `TA` | `STUDENT`, `INSTRUCTOR`, `ATTENDANCE`, `STUDENT_COURSE`, `COURSE_TA`, `COURSE_INSTRUCTOR` |
  | `2` | 🔴 **Secret** | `Instructor` | `GRADES` |
  | `3` | 🟣 **Top Secret** | `Admin` | `USERS`, `ROLE_REQUESTS`, `SECURITY_AUDIT_LOG` |
- **No Read Up (NRU)**: Enforced in `usp_MLS_ReadByClassification` and all four MLS views (`vw_MLS_Courses`, `vw_MLS_Students`, `vw_MLS_Grades`, `vw_MLS_RoleRequests`) combined with RBAC row-scoping (students see only their own record; TAs and Instructors see only their assigned courses).
- **No Write Down (`+1 Bonus`)**: Enforced via `usp_EnforceNoWriteDown` and database triggers (`trg_COURSE_NoWriteDown`, `trg_STUDENT_NoWriteDown`). Authorized higher-clearance edits required by the Security Matrix (e.g., Admin/Instructor modifying Confidential attendance or own profile) operate as **audited Trusted Subjects** logged in `SECURITY_AUDIT_LOG`.

### 5. Encryption at Rest (AES-256 + SHA-256)
- **3-Tier SQL Server Key Hierarchy**: `Database Master Key` → `SRMS_Cert` Certificate → `SRMS_AES_Key` (`AES_256`).
- **Protected Columns**:
  - `STUDENT.Student_Number_Encrypted` & `STUDENT.Phone_Encrypted` *(AES-256 via `EncryptByKey()`)*
  - `GRADES.Grade_Value_Encrypted` *(AES-256 via `EncryptByKey()`)*
  - `USERS.Username_Encrypted` & `USERS.Password_Encrypted` *(AES-256)* + `Username_Hash` & `Password_Hash` *(`SHA2_256` for secure indexed authentication)*
  - `ROLE_REQUESTS.Username_Encrypted` *(AES-256)*
- Every `OPEN SYMMETRIC KEY` call is paired with a guaranteed `CLOSE SYMMETRIC KEY` inside `BEGIN TRY ... BEGIN CATCH`.

---

## 📋 RBAC Security Matrix

Every cell below is enforced **both** at the SQL Server level ([`07_roles_and_permissions.sql`](database/07_roles_and_permissions.sql) + caller-verified stored procedures) and in the GUI router ([`gui/srms/ui/router.py`](gui/srms/ui/router.py)):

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

> [!NOTE]
> Students have **no access** to raw `Secret` grades or `Date_Entered` (matching the Security Matrix); they only view their own **published** grades declassified via `vw_StudentPublishedGrades` (satisfying Section 5.5 *Student GUI*).

---

## 🔄 Part B — Role Upgrade Request Workflow

Part B implements a controlled privilege-escalation workflow ensuring lower-privileged users can **never** self-upgrade:

```mermaid
sequenceDiagram
    actor User as Student / TA
    participant GUI as Request Role Upgrade Screen
    participant DB as SQL Server (ROLE_REQUESTS & USERS)
    actor Admin as Admin Dashboard

    User->>GUI: Select target role + Reason + Optional Comments
    GUI->>DB: EXEC dbo.usp_SubmitRoleRequest
    DB-->>GUI: Saved with Status = 'Pending' (No role change!)
    Admin->>DB: EXEC dbo.usp_Admin_GetPendingRoleRequests
    DB-->>Admin: Queue (Username, Current Role, Requested Role, Reason, Date, Status)
    alt Admin clicks Approve
        Admin->>DB: EXEC dbo.usp_Admin_ReviewRoleRequest (@Decision = 'Approve')
        DB->>DB: Atomic Transaction: Update USERS.User_Role + Clearance + SQL Role + Status='Approved'
    else Admin clicks Deny
        Admin->>DB: EXEC dbo.usp_Admin_ReviewRoleRequest (@Decision = 'Deny')
        DB->>DB: Update Status='Denied' (User role remains unchanged)
    end
```

---

## 📂 Project Structure

```text
secure-student-records-system/
├── database/                                  # Modular SQL Server scripts (01–08 + 1-click master)
│   ├── 01_create_database_and_encryption.sql  # Fresh SRMS DB + DMK → Certificate → AES-256 Key
│   ├── 02_schema.sql                          # 11 classified tables, constraints & MLS levels
│   ├── 03_seed_data.sql                       # AES-encrypted demo accounts, courses, grades & requests
│   ├── 04_views_and_mls.sql                   # Session verification UDF, MLS & Inference views
│   ├── 05_triggers_flow_and_nwd.sql           # 7 PreventDownflow triggers + 2 No Write Down triggers
│   ├── 06_stored_procedures.sql               # 28 AS CALLER SPs + 11 isolated *_Internal helpers
│   ├── 07_roles_and_permissions.sql           # 5 SQL Roles, 10 DB users, GRANT / REVOKE / DENY
│   ├── 08_verification_tests.sql              # Non-destructive verification suite (all mutations rolled back)
│   ├── build_all.sql                          # Single 1-click SSMS master script (01 through 07)
│   └── backup/                                # Save SSMS SRMS.bak deliverable here
│
├── gui/                                       # Cleanly layered Python Tkinter desktop application
│   ├── main.py                                # Application entry point
│   ├── config.example.ini                     # Safe SQL Server connection string template
│   ├── requirements.txt                       # pyodbc>=5.0
│   └── srms/
│       ├── core/                              # config.py · database.py · session.py · flow_guard.py
│       └── ui/
│           ├── app.py · router.py             # Main shell, header bar, strict Role → Tabs matrix
│           ├── components/                    # async_runner · banner · data_table · dialogs · proc_screen
│           └── screens/                       # login · profile · courses · grades · attendance
│                                              # admin_users · role_requests · statistics · security_lab
│
├── docs/
│   ├── specs/                                 # Official Fall 2025 Cover Sheet & Term Project PDF
│   ├── SRMS_Documentation_Report.md           # Full technical report & test cases (ready for PDF/Word)
│   ├── Demo_Script_5Min.md                    # Timed 5-minute viva & demo video walkthrough
│   └── SRMS_Audit_and_Changes_Summary.pdf     # Visual team audit report & architecture summary
│
├── .gitignore
└── README.md
```

---

## 🚀 Quick Start

### Prerequisites
- **Microsoft SQL Server** (Express / Developer) + **SQL Server Management Studio (SSMS)**
- **ODBC Driver 17 or 18 for SQL Server**
- **Python 3.10+** *(includes Tkinter on Windows/macOS)*

### 1. Build the Database
1. Open **SSMS** and connect to your local SQL Server instance.
2. Open and execute **[`database/build_all.sql`](database/build_all.sql)** *(or execute scripts `01` through `07` sequentially)*.
3. *(Optional)* Execute **[`database/08_verification_tests.sql`](database/08_verification_tests.sql)** to verify AES encryption, anti-spoofing, RBAC, MLS NRU/NWD, Flow Control triggers, Inference Control, and Part B — all write tests roll back cleanly so seed data remains untouched.

### 2. Configure & Launch the GUI
```powershell
cd gui
pip install -r requirements.txt

# Create your local config file from the template and set your SQL Server instance name
Copy-Item config.example.ini config.ini

# Run the desktop application
python main.py
```

> [!TIP]
> On Windows machines with multiple Python versions installed, you can launch with `py -3.13 -m pip install -r requirements.txt` and `py -3.13 main.py`.

---

## 🧪 Demo Accounts & Pre-Seeded Test Data

| Role | Clearance | Username | Password | Assigned Scope |
|---|:---:|---|---|---|
| **Admin** | `3` (Top Secret) | `admin1` | `Admin@123` | Full user directory, pending role requests, all courses |
| **Instructor** | `2` (Secret) | `inst1` / `inst2` | `Inst@123` | `inst1` → Course `101` · `inst2` → Course `102` |
| **TA** | `1` (Confidential) | `ta1` / `ta2` | `Ta@123` | `ta1` → Course `101` · `ta2` → Course `102` *(No grade access)* |
| **Student** | `1` (Confidential) | `stud1` .. `stud4` | `Stud@123` | Own profile, own attendance, own published grades |
| **Guest** | `0` (Public) | `guest1` | `Guest@123` | Public course catalog only |

### Inference Control Verification Groups
| Query Target | Group Size | Expected Outcome |
|---|:---:|---|
| Course `101` *(Database Security)* | `4` students | ✅ **Allowed** (`>= 3`) |
| Course `102` *(Data Mining)* | `2` students | 🚫 **Blocked** (`Inference Control Violation`) |
| Department `Data Science` | `3` students | ✅ **Allowed** (`>= 3`) |
| Department `Cyber Security` | `1` student | 🚫 **Blocked** (`Inference Control Violation`) |

---

## 📚 Documentation & Deliverables

| Resource | Purpose |
|---|---|
| 📄 [**Technical Documentation Report (PDF)**](docs/SRMS_Documentation_Report.pdf) | Clean minimalist 10-page academic report (Schema, ER Diagram, 5 Models, Part B, 25 Test Cases & 10 Screenshot Frames) |
| 📝 [**Technical Documentation Report (Markdown)**](docs/SRMS_Documentation_Report.md) | Editable Markdown source for the full technical documentation report |
| 📊 [**SRMS Audit & Changes Summary (PDF)**](docs/SRMS_Audit_and_Changes_Summary.pdf) | Visual 5-page breakdown of every security fix, bug resolved, and the refactored architecture |
| 🎬 [**5-Minute Demo Script**](docs/Demo_Script_5Min.md) | Timed presentation & video script hitting every Part A, Bonus (+3), and Part B rubric point |
| 🧪 [**SQL Verification Suite**](database/08_verification_tests.sql) | Automated non-destructive SQL test suite covering all 5 models, anti-spoofing, and Part B |
| 📋 [**Course Specifications & Cover Sheet**](docs/specs/) | Official Fall 2025 Term Project requirements and grading cover sheet |

---

<div align="center">
  <sub>Built for <strong>Database Security (Fall 2025)</strong> — Enforcing RBAC, Inference Control, Flow Control, Bell–LaPadula MLS, and AES-256 Encryption at Rest.</sub>
</div>
