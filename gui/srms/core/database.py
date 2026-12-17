"""Database access layer (the ONLY module that interacts with pyodbc).

Security invariants:
- One dedicated SQL Server connection per logged-in session (pooling disabled so
  SESSION_CONTEXT and EXECUTE AS USER never leak across sessions).
- All database work runs on a single background worker thread.
- Every data operation executes a stored procedure with parameterized '?' bindings.
- SQL security & validation refusals are translated cleanly without leaking raw traces.
"""
import re
from concurrent.futures import ThreadPoolExecutor

try:
    import pyodbc

    pyodbc.pooling = False
except ImportError:
    pyodbc = None

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,50}$")
_LOGIN_USER_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,50}$")
_ODBC_PREFIX = re.compile(r"^(\[[^\]]*\])+\s*")
_SQL_ERR_NUM = re.compile(r"\((\d+)\)\s*(?:\(SQLExecDirectW\)|\(SQLExecute\))?\s*$")


class DbError(Exception):
    """A sanitized database refusal or connectivity error safe to display."""

    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.message = message
        self.kind = kind  # error | auth | connection | rule
        self.detail = ""


class Result:
    def __init__(self, columns, rows):
        self.columns = columns
        self.rows = rows

    def dicts(self):
        return [dict(zip(self.columns, row)) for row in self.rows]


def _extract_sql_err_num(raw: str) -> int:
    match = _SQL_ERR_NUM.search(raw.strip())
    return int(match.group(1)) if match else 0


def _clean_message(raw: str) -> str:
    msg = _ODBC_PREFIX.sub("", raw.strip())
    msg = _SQL_ERR_NUM.sub("", msg)
    return msg.strip()


def _translate(exc: Exception) -> DbError:
    err = _translate_inner(exc)
    err.detail = " ".join(str(a) for a in exc.args)
    return err


def _translate_inner(exc: Exception) -> DbError:
    text = " ".join(str(a) for a in exc.args)
    state = str(exc.args[0]) if exc.args else ""
    low_all = text.lower()

    if (
        state.startswith("08")
        or state in ("HYT00", "HYT01")
        or "communication link" in low_all
        or "connection is closed" in low_all
        or "connection is dead" in low_all
    ):
        return DbError("The connection to the database was lost. Please log in again.", "connection")

    raw_msg = exc.args[1] if len(exc.args) > 1 else text
    err_num = _extract_sql_err_num(str(raw_msg))
    msg = _clean_message(str(raw_msg))
    low = msg.lower()

    if "authentication failed" in low:
        return DbError("Invalid username or password.", "auth")

    if err_num == 229 or "execute permission was denied" in low or "select permission was denied" in low:
        return DbError("RBAC Violation: Permission denied by SQL Server role policy.", "rule")

    rule_keywords = (
        "no read up",
        "no write down",
        "mls violation",
        "flow control",
        "inference control",
        "rbac violation",
        "access denied",
        "authentication error",
    )
    if any(k in low for k in rule_keywords):
        return DbError(msg, "rule")

    if "validation error" in low or err_num >= 50000:
        return DbError(msg, "error")

    return DbError("The database could not complete the request.", "error")


class Database:
    def __init__(self, conn_str: str, impersonate: bool = True, timeout: int = 15):
        self._conn_str = conn_str
        self._impersonate = impersonate
        self._timeout = timeout
        self._conn = None
        self._pool = ThreadPoolExecutor(max_workers=1)

    def submit(self, fn, *args):
        return self._pool.submit(fn, *args)

    def connect_as(self, username: str) -> None:
        if pyodbc is None:
            raise DbError("pyodbc is not installed. Run: pip install -r requirements.txt")
        self.close()
        if self._impersonate and not _LOGIN_USER_RE.match(username or ""):
            raise DbError("Invalid username or password.", "auth")
        try:
            self._conn = pyodbc.connect(self._conn_str, autocommit=True, timeout=self._timeout)
            if self._impersonate:
                # EXECUTE AS USER does not accept a bound parameter; input is strictly whitelisted above.
                quoted = username.replace("'", "''")
                self._conn.cursor().execute(f"EXECUTE AS USER = N'{quoted}'")
        except pyodbc.Error as exc:
            self.close()
            state = str(exc.args[0]) if exc.args else ""
            if self._impersonate and state in ("42000", "HY000") and "impersonate" in str(exc).lower():
                err = DbError("Invalid username or password.", "auth")
                err.detail = " ".join(str(a) for a in exc.args)
                raise err
            err = _translate(exc)
            if err.kind == "error":
                err = DbError(
                    "Could not connect to the database. Verify config.ini and SQL Server status.",
                    "connection",
                )
                err.detail = " ".join(str(a) for a in exc.args)
            raise err

    def login(self, username: str, password: str) -> Result:
        return self.call(
            "usp_LoginUser",
            {"Username": username, "Password": password},
            sizes=[(pyodbc.SQL_WVARCHAR, 50, 0), (pyodbc.SQL_WVARCHAR, 100, 0)],
        )

    def call(self, proc: str, params=None, sizes=None) -> Result:
        if self._conn is None:
            raise DbError("Not connected.", "connection")
        if not _IDENT.match(proc):
            raise DbError("Invalid procedure name.")
        params = params or {}
        for key in params:
            if not _IDENT.match(key):
                raise DbError("Invalid parameter name.")

        sql = f"EXEC dbo.{proc}" + (
            " " + ", ".join(f"@{k} = ?" for k in params) if params else ""
        )
        try:
            cur = self._conn.cursor()
            if sizes:
                cur.setinputsizes(sizes)
            cur.execute(sql, list(params.values()))
            while True:
                if cur.description:
                    cols = [desc[0] for desc in cur.description]
                    rows = [tuple(row) for row in cur.fetchall()]
                    return Result(cols, rows)
                if not cur.nextset():
                    return Result([], [])
        except pyodbc.Error as exc:
            raise _translate(exc)

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def shutdown(self) -> None:
        try:
            self._pool.submit(self.close).result(timeout=5)
        except Exception:
            pass
        self._pool.shutdown(wait=False)
