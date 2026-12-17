# Secure Student Records Management System (SRMS)

**Database Security — Fall 2025 Term Project (Part A Core + Bonus + Part B Role Upgrade Workflow)**

SRMS is a secure academic records desktop application built on **Microsoft SQL Server** and **Python (Tkinter + pyodbc)**. Every data operation executes exclusively through parameterized SQL Server stored procedures — the application never runs direct `SELECT/INSERT/UPDATE/DELETE` statements on base tables.

---

## 1. Project Architecture

```text
Database security/
├── database/                                  # Modular SQL Server security scripts
│   ├── 01_create_database_and_encryption.sql  # Database + DMK -> Certificate -> AES-256 key
│   ├── 02_schema.sql                          # Classified tables, keys, constraints, MLS levels
│   ├── 03_seed_data.sql                       # AES-encrypted demo accounts & academic data
│   ├── 04_views_and_mls.sql                   # Session verification UDF, MLS & Inference views
│   ├── 05_triggers_flow_and_nwd.sql           # Flow Control (declassification) & NWD triggers
│   ├── 06_stored_procedures.sql               # Caller-verified SPs (RBAC, MLS, Flow, Inference, Part B)
│   ├── 07_roles_and_permissions.sql           # 5 SQL Roles, DB Users, GRANT / REVOKE / DENY
│   ├── 08_verification_tests.sql              # Non-destructive test suite (all mutations rolled back)
│   ├── build_all.sql                          # Single 1-click SSMS master script (01 through 07)
│   └── backup/                                # Place SRMS.bak here after backing up in SSMS
│
├── gui/                                       # Layered Python Tkinter desktop application
│   ├── main.py                                # Entry point
│   ├── config.ini                             # Local SQL Server connection string
│   ├── config.example.ini                     # Safe connection string template
│   ├── requirements.txt                       # pyodbc>=5.0
│   └── srms/
│       ├── core/                              # Config, Session, pyodbc Database layer, Flow Guard
│       └── ui/                                # App shell, RBAC Router, reusable Components, Domain Screens
│
├── docs/
│   ├── specs/                                 # Official Cover Sheet & Term Project PDF
│   ├── SRMS_Documentation_Report.md           # Full project documentation & test cases report
│   └── Demo_Script_5Min.md                    # Timed 5-minute demonstration & video script
└── README.md
```

---

## 2. Security Models Implemented

| Model | Database Enforcement | GUI Enforcement |
|---|---|---|
| **Access Control (RBAC)** | 5 SQL Roles (`Admin`, `Instructor`, `TA`, `Student`, `GuestRole`), least-privilege `GRANT`/`REVOKE`/`DENY`, caller-verified SPs (`fn_GetVerifiedUserID()` binds `SESSION_CONTEXT` to real `USER_NAME()`). | Strict role-to-tab router (`srms/ui/router.py`); database denials rendered clearly. |
| **Inference Control** | Minimum query set size `>= 3` in `vw_Restricted_CourseStats`, `vw_Restricted_DepartmentStats`, `usp_GetCourseStats`, `usp_GetDepartmentStats`, `usp_GetCourseGradeStatistics`. | Statistics screen blocks groups `< 3` (Course 102, Cyber Security dept) and hides grade stats from TA/Student. |
| **Flow Control (+2 Bonus)** | `usp_PreventDownflow`, `usp_TransferClassifiedData`, and `PreventDownflow` triggers on all classified tables (`GRADES`, `ATTENDANCE`, `ROLE_REQUESTS`, `USERS`, `STUDENT`, `INSTRUCTOR`, `SECURITY_AUDIT_LOG`). | No export/save/print actions; `Ctrl+C/X/V/A/S/P`, right-click, drag blocked on Secret/Top Secret panels with live visual feedback and clipboard wipe on tab switch/logout. |
| **Multilevel Security (+1 Bonus)** | 4 levels (`0` Public → `3` Top Secret), RBAC-scoped MLS views, NRU in `usp_MLS_ReadByClassification`, NWD in `usp_EnforceNoWriteDown` + `trg_COURSE_NoWriteDown` + `trg_STUDENT_NoWriteDown`, audited Trusted Subjects. | Dynamic clearance & classification banners + live **Security Lab** for testing NRU, NWD, and Flow Control. |
| **Encryption at Rest** | DMK → `SRMS_Cert` → `SRMS_AES_Key` (`AES_256`) using `EncryptByKey()` / `DecryptByKey()` for Grades, Student ID, Phone, Username, Password + `SHA2_256` hashing for login. | Application never sees encryption keys; all cryptographic operations stay inside SQL Server. |
| **Part B: Role Upgrade Workflow** | `ROLE_REQUESTS` table, `usp_SubmitRoleRequest`, `usp_GetMyRoleRequests`, `usp_Admin_GetPendingRoleRequests`, `usp_Admin_ReviewRoleRequest` (atomic `USERS` + SQL role update on Approve only). | Dedicated **Request Role Upgrade** tab (Student/TA) and **Pending Role Requests** Admin dashboard (`Approve` / `Deny`). |

---

## 3. Setup & Running

### Step 1 — Build the SQL Server Database
1. Open **SQL Server Management Studio (SSMS)**.
2. Run **`database/build_all.sql`** (or run `database/01_*.sql` through `07_*.sql` in order).
3. *(Optional)* Run **`database/08_verification_tests.sql`** to verify all security controls (all write tests roll back cleanly).
4. Generate the deliverable backup in SSMS: Right-click `SRMS` → **Tasks → Back Up…** → save to `database/backup/SRMS.bak`.

### Step 2 — Run the Desktop GUI
```powershell
cd gui
pip install -r requirements.txt
# Edit config.ini (or copy config.example.ini -> config.ini) with your SQL Server instance
python main.py
```

---

## 4. Demo Accounts

| Role | Clearance Level | Username | Password | Scope / Notes |
|---|---:|---|---|---|
| **Admin** | 3 (Top Secret) | `admin1` | `Admin@123` | Full user management, pending role requests, all courses |
| **Instructor** | 2 (Secret) | `inst1` / `inst2` | `Inst@123` | `inst1` → Course 101; `inst2` → Course 102 |
| **TA** | 1 (Confidential) | `ta1` / `ta2` | `Ta@123` | `ta1` → Course 101; `ta2` → Course 102 (no grade access) |
| **Student** | 1 (Confidential) | `stud1` .. `stud4` | `Stud@123` | Own profile, own attendance, own published grades |
| **Guest** | 0 (Public) | `guest1` | `Guest@123` | Public course information only |

### Pre-Seeded Inference Control Test Groups
- **Course `101` (Database Security)**: 4 students → **Allowed** (`>= 3`)
- **Course `102` (Data Mining)**: 2 students → **Blocked** (`< 3`)
- **Department `Data Science`**: 3 students → **Allowed** (`>= 3`)
- **Department `Cyber Security`**: 1 student → **Blocked** (`< 3`)
