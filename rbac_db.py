import hashlib
import hmac
import json
import os
import sqlite3
from pathlib import Path

RBAC_DB = Path(os.environ.get("DEVSECOPS_RBAC_DB", "/opt/devsecops-ai/rbac.db"))

ALL_PAGES = [
    "All Jobs",
    "Executive Overview",
    "Findings Triage",
    "AI Analysis",
    "SCA & SBOM",
    "Threat Intel",
    "Reports",
    "User Management",
]

def get_conn() -> sqlite3.Connection:
    RBAC_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(RBAC_DB), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000).hex()
    return f"pbkdf2_sha256${salt}${dk}"

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt, expected = stored.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def init_rbac_db() -> None:
    with get_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
            allowed_jobs_json TEXT NOT NULL DEFAULT '["dfos-devn"]',
            allowed_pages_json TEXT NOT NULL DEFAULT '["Executive Overview"]',
            is_active INTEGER NOT NULL DEFAULT 1,
            last_login_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS rbac_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target_user TEXT,
            details TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        """)
        if not conn.execute("SELECT 1 FROM users WHERE username = 'admin'").fetchone():
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, allowed_jobs_json, allowed_pages_json, is_active)
                VALUES (?, ?, 'admin', '["*"]', ?, 1)
                """,
                ("admin", hash_password("ChangeMe@123"), json.dumps(ALL_PAGES)),
            )

def authenticate_user(username: str, password: str) -> dict | None:
    uname = username.strip()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND is_active = 1",
            (uname,),
        ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            conn.execute(
                "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, 'LOGIN_FAILED', ?, 'Invalid credentials or inactive user')",
                (uname or "anonymous", uname or "anonymous"),
            )
            return None
        conn.execute("UPDATE users SET last_login_at = datetime('now') WHERE id = ?", (row["id"],))
        conn.execute(
            "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, 'LOGIN_SUCCESS', ?, ?)",
            (row["username"], row["username"], f"role={row['role']}"),
        )
    return {
        "username": row["username"],
        "role": row["role"],
        "jobs": json.loads(row["allowed_jobs_json"] or "[]"),
        "pages": json.loads(row["allowed_pages_json"] or "[]"),
    }

def upsert_user(
    actor: str,
    username: str,
    password: str | None,
    role: str,
    jobs: list[str],
    pages: list[str],
    is_active: int,
) -> None:
    uname = username.strip()
    jobs_json = json.dumps(jobs)
    pages_json = json.dumps(pages)
    with get_conn() as conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (uname,)).fetchone()
        if existing:
            if password:
                conn.execute(
                    """
                    UPDATE users
                    SET password_hash = ?, role = ?, allowed_jobs_json = ?, allowed_pages_json = ?, is_active = ?, updated_at = datetime('now')
                    WHERE username = ?
                    """,
                    (hash_password(password), role, jobs_json, pages_json, is_active, uname),
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET role = ?, allowed_jobs_json = ?, allowed_pages_json = ?, is_active = ?, updated_at = datetime('now')
                    WHERE username = ?
                    """,
                    (role, jobs_json, pages_json, is_active, uname),
                )
            action = "UPDATE_USER"
        else:
            if not password:
                raise ValueError("Password is required for a new user.")
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, allowed_jobs_json, allowed_pages_json, is_active)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uname, hash_password(password), role, jobs_json, pages_json, is_active),
            )
            action = "CREATE_USER"
        conn.execute(
            "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, ?, ?, ?)",
            (actor, action, uname, f"role={role}, jobs={jobs_json}, active={is_active}"),
        )

def delete_user(actor: str, username: str) -> None:
    uname = (username or "").strip()
    if not uname:
        raise ValueError("Username is required.")
    if uname == actor:
        raise ValueError("You cannot delete your own active account.")
    with get_conn() as conn:
        row = conn.execute("SELECT id, role, is_active FROM users WHERE username = ?", (uname,)).fetchone()
        if not row:
            raise ValueError(f"User '{uname}' not found.")
        if row["role"] == "admin" and row["is_active"] == 1:
            active_admins = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()["cnt"]
            if active_admins <= 1:
                raise ValueError("Cannot delete the last active admin.")
        conn.execute("DELETE FROM users WHERE username = ?", (uname,))
        conn.execute(
            "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, 'DELETE_USER', ?, ?)",
            (actor, uname, f"deleted_role={row['role']}"),
        )
