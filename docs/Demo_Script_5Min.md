# SRMS — 5-Minute Demo & Video Script

Keep the recording crisp, showing **SQL Server (SSMS)** for 45 seconds and the **Python Tkinter GUI** for the remaining 4 minutes 15 seconds so every single rubric item (Part A + 3 Bonus Marks + Part B) is unmistakably proven.

---

### 0:00 – 0:45 | Database Architecture & AES-256 Encryption (SSMS)
1. Show the `database/` modular scripts (`01` through `08` + `build_all.sql`).
2. Run **Test 1** in `08_verification_tests.sql` showing raw `VARBINARY` ciphertext alongside `DecryptByKey()` plaintext for `Username`, `Student_ID`, `Phone`, and `Grades`.
3. Mention briefly: *"DMK → Certificate → AES-256 symmetric key; passwords also use SHA2_256 hashing for login; every operation goes through caller-verified stored procedures with SQL Roles (`GRANT`/`REVOKE`/`DENY`)."*

---

### 0:45 – 1:25 | Login, Guest Isolation & Student RBAC (GUI)
1. **Login as `guest1` / `Guest@123`**:
   - Point out header: `Role: Guest | Clearance: 0 (PUBLIC)`.
   - Show **only 1 tab (`Public Courses`)** is visible — zero access to profiles, attendance, grades, or stats.
   - Click **Logout**.
2. **Login as `stud1` / `Stud@123`**:
   - Point out header: `Role: Student | Clearance: 1 (CONFIDENTIAL)`.
   - Click **`My Profile`** (read-only, AES-decrypted Student ID & Phone), **`My Attendance`** (own records only), **`My Published Grades`** (published grades only, no `Date_Entered`).

---

### 1:25 – 2:10 | Inference Control & MLS No Read Up (Still as `stud1`)
1. Open **`Statistics` → `Per Course`**:
   - Enter `101` → **Load** → **Allowed** (4 students `>= 3`).
   - Enter `102` → **Load** → **Blocked** (`Inference Control Violation: Query set size < 3`).
   - *(Optional quick check)* `Per Department` → `Cyber Security` → **Blocked** (1 student `< 3`).
2. Open **`Security Lab`**:
   - Target Level `1` → **Attempt Read** → **Allowed** (returns ONLY `stud1`'s own row).
   - Target Level `2` → **Attempt Read** → **Blocked** (`MLS No Read Up (NRU) Violation`).
3. Click **Logout**.

---

### 2:10 – 2:45 | TA Isolation (No Access to Grades)
1. **Login as `ta1` / `Ta@123`**:
   - Show **`My Students`** (Course 101 students only) and **`Attendance`** (toggle Present/Absent to show write works).
   - Point out: **No `Grades` tab** and **No `Grades` sub-tab in `Statistics`** — strict enforcement of `"TA: No access to grades"`.
   - Click **Logout**.

---

### 2:45 – 3:45 | Instructor — Secret Grades, NWD Bonus & Flow Control Bonus
1. **Login as `inst1` / `Inst@123`**:
   - Point out header: `Role: Instructor | Clearance: 2 (SECRET)`.
   - Open **`Grades`** (Red `CLASSIFICATION: SECRET` banner):
     - Show Course 101 AES-decrypted grades (`Date_Entered` visible).
     - **Bonus +2 Proof**: Press `Ctrl+C`, `Ctrl+S`, `Ctrl+P`, and right-click → show the banner flashing **`[BLOCKED]`** and paste into Notepad to prove clipboard is empty!
2. Open **`Security Lab`**:
   - **MLS No Write Down (Bonus +1)**: Select Target Table `STUDENT` (Level 1) → **Attempt Write** → **Blocked** (`MLS No Write Down Violation`).
   - **Flow Control**: Source `GRADES` (2) → Target `COURSE` (0) → **Attempt Transfer** → **Blocked** (`Flow Control Violation: Downflow blocked`).
   - Source `STUDENT` (1) → Target `GRADES` (2) → **Attempt Transfer** → **Allowed** (upward flow).
3. Click **Logout**.

---

### 3:45 – 5:00 | Part B — Role Upgrade Request Workflow (10 Marks)
1. **Login as `stud2` / `Stud@123`**:
   - Open **`Request Role Upgrade`**.
   - Select `TA`, enter a reason + optional comment → **Submit Request**.
   - Show request appearing in **`My Submitted Requests`** with status **`Pending`** while header still shows `Role: Student` (no self-upgrade).
   - Click **Logout**.
2. **Login as `admin1` / `Admin@123`**:
   - Point out header: `Role: Admin | Clearance: 3 (TOP SECRET)`.
   - Show **`Manage Users`** (Top Secret, Add User / Assign Role).
   - Open **`Pending Role Requests`**:
     - Point out all 6 required columns (`Username`, `Current Role`, `Requested Role`, `Reason`, `Date Submitted`, `Status`).
     - Select `stud2`'s request → Click **Approve** → Confirm.
     - Select `stud1`'s request → Click **Deny** → Confirm.
   - Switch back to **`Manage Users`** → Refresh → prove `stud2` is now **`TA`** while `stud1` remained **`Student`**!
3. Wrap up with a 1-sentence summary & thank you!
