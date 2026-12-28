import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
import streamlit as st
from rbac_db import ALL_PAGES, authenticate_user, get_conn, init_rbac_db

IDLE_TIMEOUT_SEC = int(os.environ.get("DEVSECOPS_IDLE_TIMEOUT_SEC", "600"))  # 10 minutes
_DB_PATH = Path(os.environ.get("DEVSECOPS_RBAC_DB", "/opt/devsecops-ai/rbac.db"))
_SECRET = os.environ.get("DEVSECOPS_SESSION_SECRET") or hashlib.sha256(
    _DB_PATH.read_bytes() if _DB_PATH.exists() else b"dfos-fallback"
).hexdigest()

def _init_sessions() -> None:
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                jobs_json TEXT NOT NULL,
                pages_json TEXT NOT NULL,
                last_activity_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(auth_sessions)").fetchall()}
        if "last_activity_at" not in cols:
            conn.execute("ALTER TABLE auth_sessions ADD COLUMN last_activity_at INTEGER NOT NULL DEFAULT 0")

def _token_hash(raw: str) -> str:
    return hmac.new(_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()

def _create_session(user: dict) -> str:
    _init_sessions()
    raw = secrets.token_urlsafe(24)
    now = int(time.time())
    with get_conn() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (now,))
        conn.execute(
            """
            INSERT INTO auth_sessions
                (token_hash, username, role, jobs_json, pages_json, last_activity_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _token_hash(raw),
                user["username"],
                user["role"],
                json.dumps(user.get("jobs") or []),
                json.dumps(user.get("pages") or []),
                now,
                now + IDLE_TIMEOUT_SEC,
            ),
        )
    return raw

def _load_and_touch_session(raw: str) -> tuple[dict | None, str]:
    if not raw:
        return None, "missing"
    _init_sessions()
    now = int(time.time())
    th = _token_hash(raw)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT username, role, jobs_json, pages_json, last_activity_at, expires_at FROM auth_sessions WHERE token_hash = ?",
            (th,),
        ).fetchone()
        if not row:
            return None, "invalid"
        last_act = row["last_activity_at"] or (row["expires_at"] - IDLE_TIMEOUT_SEC)
        if now - last_act > IDLE_TIMEOUT_SEC or row["expires_at"] < now:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (th,))
            conn.execute(
                "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, 'SESSION_IDLE_TIMEOUT', ?, 'Idle for > 10 minutes')",
                (row["username"], row["username"]),
            )
            return None, "expired"

        # Refresh sliding 10-minute window on active rerun
        new_exp = now + IDLE_TIMEOUT_SEC
        conn.execute(
            "UPDATE auth_sessions SET last_activity_at = ?, expires_at = ? WHERE token_hash = ?",
            (now, new_exp, th),
        )
        return {
            "username": row["username"],
            "role": row["role"],
            "jobs": json.loads(row["jobs_json"] or "[]"),
            "pages": json.loads(row["pages_json"] or "[]"),
        }, "ok"

def require_login() -> dict:
    init_rbac_db()

    # Check active session token first (supports 10-min sliding idle timeout)
    tok = st.session_state.get("auth_token") or st.query_params.get("s")
    if isinstance(tok, str) and tok:
        user, status = _load_and_touch_session(tok)
        if user:
            st.session_state["auth_user"] = user
            st.session_state["auth_token"] = tok
            return user
        st.session_state.pop("auth_user", None)
        st.session_state.pop("auth_token", None)
        if "s" in st.query_params:
            st.query_params.pop("s", None)
        if status == "expired":
            st.warning("Session expired after 10 minutes of inactivity. Please sign in again.")

    st.markdown(
        """
        <style>
        .dfos-login-hero {
            padding: 2.2rem 2.3rem;
            border-radius: 18px;
            border: 1px solid rgba(56, 189, 248, 0.25);
            background:
                radial-gradient(circle at 18% 20%, rgba(56, 189, 248, 0.24), transparent 48%),
                radial-gradient(circle at 85% 80%, rgba(16, 185, 129, 0.14), transparent 45%),
                linear-gradient(155deg, rgba(15, 23, 42, 0.96), rgba(9, 13, 24, 0.98));
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
        }
        .dfos-login-badge {
            display: inline-block;
            font-size: 11px;
            letter-spacing: 0.09em;
            text-transform: uppercase;
            color: #38bdf8;
            background: rgba(56, 189, 248, 0.12);
            border: 1px solid rgba(56, 189, 248, 0.30);
            padding: 5px 12px;
            border-radius: 999px;
            margin-bottom: 1rem;
        }
        .dfos-login-hero h1 {
            margin: 0 0 0.75rem 0;
            font-size: 1.95rem;
            line-height: 1.2;
            color: #f8fafc;
            font-weight: 700;
        }
        .dfos-login-hero p {
            margin: 0 0 1.4rem 0;
            color: #94a3b8;
            font-size: 0.95rem;
            line-height: 1.6;
        }
        .dfos-login-pills {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
        }
        .dfos-login-pill {
            font-size: 12px;
            color: #cbd5e1;
            background: rgba(30, 41, 59, 0.82);
            border: 1px solid rgba(148, 163, 184, 0.20);
            padding: 5px 10px;
            border-radius: 8px;
        }
        .dfos-signin-hdr {
            margin: 0.4rem 0 0.9rem 0;
        }
        .dfos-signin-hdr h2 {
            margin: 0;
            font-size: 1.45rem;
            color: #f8fafc;
        }
        .dfos-signin-hdr div {
            color: #94a3b8;
            font-size: 0.88rem;
            margin-top: 2px;
        }
        div[data-testid="stForm"] {
            border-radius: 16px !important;
            border: 1px solid rgba(148, 163, 184, 0.22) !important;
            background: rgba(15, 23, 42, 0.82) !important;
            padding: 1.4rem 1.5rem !important;
            box-shadow: 0 18px 40px rgba(0, 0, 0, 0.35) !important;
        }

        header[data-testid="stHeader"] {
            background: transparent !important;
            height: 2.5rem !important;
        }
        .block-container {
            padding-top: 3.2rem !important;
            padding-bottom: 2rem !important;
            max-width: 1120px !important;
        }
        .dfos-login-hero {
            min-height: 315px;
            display: flex;
            flex-direction: column;
            justify-content: center;
        }
        .dfos-signin-hdr {
            margin: 0 0 0.75rem 0;
            padding-top: 0.25rem;
        }

        .dfos-login-badge {
            display: inline-flex !important;
            width: fit-content !important;
            max-width: max-content !important;
        }
        .dfos-login-hero {
            min-height: 330px;
            padding: 2rem 2.2rem !important;
            margin-right: 0.25rem;
        }
        div[data-testid="stForm"] {
            padding: 1.5rem 1.6rem !important;
            margin-left: 0.25rem;
        }
        .dfos-signin-hdr {
            margin: 0 0 0.85rem 0.25rem !important;
        }

        /* DFOS_SIGNIN_FORM_GAP_V1 */
        .dfos-signin-hdr {
            margin: 0 0 1.4rem 0.25rem !important;
        }
        div[data-testid="stForm"] {
            margin-top: 0.75rem !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    _l_left, _l_spacer, _l_right = st.columns([1.15, 0.14, 0.92], gap="small")
    with _l_left:
        st.markdown(
            """
            <div class="dfos-login-hero">
              <div class="dfos-login-badge">DF-OS · DevSecOps Command</div>
              <h1>Security Triage &amp; AI Command Center</h1>
              <p>Unified CI/CD vulnerability telemetry, CISA KEV &amp; EPSS prioritization,
              SBOM tracking, and local Ollama + LangGraph triage for PHP/CodeIgniter builds.</p>
              <div class="dfos-login-pills">
                <span class="dfos-login-pill">Jenkins SQLite</span>
                <span class="dfos-login-pill">LangGraph + Ollama</span>
                <span class="dfos-login-pill">7-Source Threat Intel</span>
                <span class="dfos-login-pill">10-Min RBAC Session</span>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with _l_right:
        st.markdown(
            '<div class="dfos-signin-hdr"><h2>Sign In</h2><div>Authenticate to access builds, reports &amp; AI triage</div></div>',
            unsafe_allow_html=True,
        )
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="admin")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)
            submitted = st.form_submit_button("Sign In", type="primary", width="stretch")

    if submitted:
        user = authenticate_user(username, password)
        if user:
            raw_tok = _create_session(user)
            st.session_state["auth_user"] = user
            st.session_state["auth_token"] = raw_tok
            st.query_params["s"] = raw_tok
            st.rerun()
        st.error("Invalid username/password or inactive account.")
    st.stop()

def _do_logout_callback() -> None:
    actor = (st.session_state.get("auth_user") or {}).get("username") or "unknown"
    raw_tok = st.session_state.pop("auth_token", None) or st.query_params.get("s")
    try:
        with get_conn() as conn:
            if isinstance(raw_tok, str) and raw_tok:
                conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_token_hash(raw_tok),))
            conn.execute(
                "INSERT INTO rbac_audit_log (actor, action, target_user, details) VALUES (?, 'LOGOUT', ?, 'Manual logout')",
                (actor, actor),
            )
    except sqlite3.Error:
        pass
    for k in [k for k in list(st.session_state.keys()) if k.startswith("auth_")]:
        st.session_state.pop(k, None)
    st.session_state["_logged_out_now"] = True
    st.query_params.clear()


def render_logout_button(container=None, key: str = "logout_btn") -> None:
    if st.session_state.pop("_logged_out_now", False):
        st.rerun()
    target = container if container is not None else st.sidebar
    target.button("Logout", key=key, width="stretch", on_click=_do_logout_callback)

def allowed_pages_for_user(user: dict) -> list[str]:
    pages = user.get("pages") or []
    return [p for p in ALL_PAGES if p in pages]
