import base64
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from graph import (
    FILES,
    ORDER,
    SQLITE_DB_DIR,
    list_jobs_fs,
    list_jobs_sqlite,
    models,
    pipeline,
)
from parsers import parse

BUILDS = Path(os.getenv("BUILDS_DIR", "/var/lib/jenkins/jobs/devsecops/builds"))
LOGO_PATH = Path(os.getenv("DFOS_LOGO_PATH", "/opt/devsecops-ai/assets/dfos-logo.png"))
IST = timezone(timedelta(hours=5, minutes=30))
COLORS = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#3b82f6", "Low": "#10b981"}
SEV_ORDER = ["Critical", "High", "Medium", "Low"]
NAMES = {
    "semgrep": "Semgrep",
    "trivy": "Trivy",
    "gitleaks": "Gitleaks",
    "zap": "OWASP ZAP",
    "zap-dast": "OWASP ZAP",
    "psalm": "Psalm",
    "retire": "Retire.js",
    "trivy-sbom": "Trivy SBOM",
    "syft-sbom": "Syft SBOM",
}
PAGES = ["All Jobs", "Executive Overview", "Findings Triage", "AI Analysis", "SCA & SBOM", "Threat Intel", "Reports", "User Management"]

PSALM_FIX = {
    "255": "Validate & whitelist path (basename/realpath inside allowed dir); migrate PHPExcel to PhpSpreadsheet.",
    "371": "Validate URL with filter_var($url, FILTER_VALIDATE_URL) & restrict scheme to http/https.",
    "254": "Use prepared statements / parameterized queries; remove raw SQL concatenation.",
}


def _clean_triage_df(df):
    import pandas as pd
    if df is None or getattr(df, "empty", True):
        return df
    out = df.replace(["nan", "NaN", "None", "null", ""], pd.NA)
    base = [c for c in ["severity", "tool", "title", "description", "file", "line"] if c in out.columns]
    drop_ai = {"Remediation / Fix", "AI Code Patch", "AI Verify Step", "AI Root Cause", "ai_model", "ai_fix_summary"}
    extra = [
        c for c in out.columns
        if c not in base and c not in drop_ai
        and out[c].notna().any()
        and not (getattr(out[c].dtype, "kind", "") == "b" and not out[c].any())
    ]
    return out[base + extra]

st.set_page_config(page_title="DFOS Security Console", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
      .block-container { padding-top: 0.75rem; padding-bottom: 0.75rem; }
      [data-testid="stVerticalBlock"],
      [data-testid="stHorizontalBlock"],
      [data-testid="stHorizontalBlock"] > div {
        gap: 0px !important;

      [data-testid="stHorizontalBlock"] {
        align-items: flex-start !important;
      }
      .panel {
        height: auto !important;
      }

        row-gap: 0px !important;
        column-gap: 0px !important;
      }
      .element-container,
      [data-testid="stMarkdownContainer"],
      [data-testid="stTable"],
      [data-testid="stDataFrame"],
      .panel {
        margin: 0 !important;
        margin-bottom: 0 !important;
      }
      .panel {
        border-radius: 0 !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


from auth_gate import allowed_pages_for_user, render_logout_button, require_login
from rbac_db import ALL_PAGES, delete_user, get_conn, upsert_user

_auth_user = require_login()
_role = _auth_user.get("role", "viewer")
_can_edit = _role in {"editor", "admin"}
_allowed_jobs = _auth_user.get("jobs") or []
# render_logout_button() moved to top_right
st.sidebar.caption(f"User: `{_auth_user['username']}` | Role: `{_role}`")

st.markdown("""<style>
#MainMenu,footer,[data-testid="stToolbarActions"],[data-testid="stDecoration"]{visibility:hidden;display:none}
header[data-testid="stHeader"]{background:transparent!important;visibility:visible!important}
[data-testid="stSidebarCollapsedControl"],[data-testid="collapsedControl"]{visibility:visible!important;display:flex!important}

/* Enterprise Carbon Theme */
.stApp{background:#090d16;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Roboto,sans-serif}
.block-container{padding:1.15rem 2.1rem 2.4rem;max-width:1580px}
section[data-testid="stSidebar"]{background:#0c111d;border-right:1px solid #1f2937}

/* Top Bar */
.ent-topbar{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px;
  padding:15px 20px;margin-bottom:16px;background:#0f172a;border:1px solid #1e293b;border-radius:10px;
}
.ent-title{font-size:20px;font-weight:700;color:#f8fafc;letter-spacing:-0.02em;margin:0}
.ent-meta{font-size:12px;color:#94a3b8;margin-top:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.ent-badges{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.badge{
  display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:6px;
  font-size:11.5px;font-weight:600;border:1px solid #334155;background:#1e293b;color:#e2e8f0;
}
.badge-ok{background:#052e16;border-color:#166534;color:#4ade80}
.badge-warn{background:#451a03;border-color:#92400e;color:#fbbf24}
.badge-crit{background:#450a0a;border-color:#991b1b;color:#f87171}

/* Panels */
.panel{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:15px 18px;margin-bottom:14px;overflow:visible}
.panel-hdr{
  display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;
  padding-bottom:9px;border-bottom:1px solid #1e293b;
}
.panel-title{font-size:12.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#cbd5e1}
.panel-sub{font-size:11.5px;color:#64748b}

/* KPI Strip */
.kpi{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:15px 16px;height:100%}
.kpi.crit{border-top:3px solid #ef4444}
.kpi.high{border-top:3px solid #f97316}
.kpi.med{border-top:3px solid #3b82f6}
.kpi.low{border-top:3px solid #10b981}
.kpi.score{border-top:3px solid #8b5cf6}
.kpi-k{font-size:11px;font-weight:700;color:#94a3b8;text-transform:uppercase;letter-spacing:0.06em}
.kpi-v{font-size:32px;font-weight:700;color:#f8fafc;line-height:1.15;margin:6px 0 4px;font-variant-numeric:tabular-nums}
.kpi-d{font-size:11.5px;color:#64748b}

/* Funnel & Coverage Rows */
.funnel-row{display:flex;align-items:center;gap:10px;margin:10px 0;font-size:12.5px}
.funnel-lbl{width:122px;color:#cbd5e1;font-weight:500}
.funnel-bar-bg{flex:1;height:10px;background:#1e293b;border-radius:99px;overflow:hidden}
.funnel-bar{height:100%;border-radius:99px}
.funnel-num{width:52px;text-align:right;font-weight:700;color:#f1f5f9;font-variant-numeric:tabular-nums}

.ent-row{display:flex;align-items:center;justify-content:space-between;padding:7px 0;border-bottom:1px solid #1e293b;font-size:13px}
.ent-row:last-child{border:0}
.ent-row .left{color:#e2e8f0;font-weight:500}
.ent-row .right{display:flex;align-items:center;gap:8px;font-variant-numeric:tabular-nums}

/* Top Finding Box */
.tf-box{background:#0f172a;border:1px solid #7f1d1d;border-radius:10px;overflow:hidden;margin-bottom:14px}
.tf-hdr{background:#2b1116;padding:12px 16px;border-bottom:1px solid #7f1d1d;display:flex;align-items:center;justify-content:space-between;gap:10px}
.tf-title{font-size:14px;font-weight:700;color:#fecaca}
.tf-body{display:grid;grid-template-columns:1fr 1.3fr;gap:16px;padding:14px 16px;font-size:13px}
.tf-k{font-size:11px;font-weight:700;text-transform:uppercase;color:#94a3b8;letter-spacing:0.05em;margin-bottom:4px}
.tf-v{color:#e2e8f0;line-height:1.55;overflow-wrap:anywhere}
.tf-v code{display:inline-block;overflow-wrap:anywhere;background:#111827;padding:2px 6px;border-radius:5px;border:1px solid #1f2937}

/* Job cards */
.jobcard{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:14px 16px;margin-bottom:10px}
.jobcard.active{border-color:#3b82f6;background:#111c33}
.jobcard .jn{font-size:15px;font-weight:700;color:#f8fafc}
.jobcard .jm{font-size:12px;color:#94a3b8;margin-top:6px;line-height:1.6}

/* Sidebar Branding */
.brand{padding:10px;margin-bottom:14px;border-bottom:1px solid #1e293b;text-align:center}
.brand span{display:block;font-size:10.5px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-top:7px}
.sidefoot{font-size:11px;color:#64748b;padding-top:12px;margin-top:14px;border-top:1px solid #1e293b;line-height:1.65}
</style>""", unsafe_allow_html=True)


def logo_html() -> str:
    if LOGO_PATH.is_file():
        b64 = base64.b64encode(LOGO_PATH.read_bytes()).decode("ascii")
        return (
            f'<img src="data:image/png;base64,{b64}" alt="Df-OS Logo" '
            'style="width:100%;max-width:210px;height:auto;display:block;margin:0 auto;border-radius:8px;" />'
        )
    return '<div style="font-size:18px;font-weight:800;color:#f8fafc;">Df-OS</div>'


def status_badge(status):
    s = str(status or "").upper()
    cls = "badge-crit" if s in ("FAILURE", "FAILED", "ABORTED") else "badge-warn" if s in ("UNSTABLE", "UNKNOWN") else "badge-ok"
    return f'<span class="badge {cls}">● {escape(status or "UNKNOWN")}</span>'


def fmt_utc_short(val):
    if not val:
        return "-"
    try:
        dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%d %b, %H:%M UTC")
    except ValueError:
        return str(val)[:16]


def compute_posture_score(counts, kev_count=0):
    penalty = (
        counts.get("Critical", 0) * 12
        + counts.get("High", 0) * 2.5
        + counts.get("Medium", 0) * 0.4
        + kev_count * 15
    )
    score = max(0, min(100, round(100 - min(penalty, 95))))
    grade = "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return score, grade


def load_build_analysis(db_path: str, job_name: str, build_number: int) -> dict:
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as _c:
            b_cols = {r[1] for r in _c.execute("PRAGMA table_info(builds)").fetchall()}
            raw = None
            if "analysis_json" in b_cols:
                _row = _c.execute(
                    "SELECT analysis_json FROM builds WHERE build_name=? AND build_number=?",
                    (job_name, int(build_number)),
                ).fetchone()
                raw = _row[0] if _row else None
            elif "findings" in {r[0] for r in _c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}:
                f_cols = {r[1] for r in _c.execute("PRAGMA table_info(findings)").fetchall()}
                if "analysis_json" in f_cols:
                    _row = _c.execute(
                        """SELECT f.analysis_json FROM findings f
                           JOIN builds b ON b.id = f.build_id
                           WHERE b.build_name=? AND b.build_number=?
                             AND f.analysis_json IS NOT NULL AND f.analysis_json != ''
                           ORDER BY f.kev DESC, f.id DESC LIMIT 1""",
                        (job_name, int(build_number)),
                    ).fetchone()
                    raw = _row[0] if _row else None
            if not raw:
                return {}
            parsed = json.loads(raw) if isinstance(raw, str) else dict(raw)
            return parsed if isinstance(parsed, dict) else {}
    except (sqlite3.Error, TypeError, ValueError):
        return {}


@st.cache_data(ttl=30)
def load_finding_ai_solutions_df(db_path: str, job_name: str, build_number: int) -> pd.DataFrame:
    cols = [
        "finding_id", "tool", "severity", "file_path", "line", "cve", "title",
        "ai_root_cause", "ai_fix_summary", "ai_code_patch", "ai_verify_step", "ai_model",
    ]
    if not db_path or not Path(db_path).exists():
        return pd.DataFrame(columns=cols)
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as c:
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if not {"findings", "builds", "finding_ai_solutions"} <= tables:
                return pd.DataFrame(columns=cols)
            has_tools = "tools" in tables
            tool_sel = "COALESCE(t.tool_key, CAST(f.tool_id AS TEXT))" if has_tools else "CAST(f.tool_id AS TEXT)"
            join_tools = "LEFT JOIN tools t ON t.id = f.tool_id" if has_tools else ""
            query = f"""
                SELECT
                    f.id AS finding_id,
                    {tool_sel} AS tool,
                    f.severity,
                    f.file_path,
                    f.line,
                    f.cve,
                    f.title,
                    s.root_cause AS ai_root_cause,
                    s.fix_summary AS ai_fix_summary,
                    s.code_patch AS ai_code_patch,
                    s.verify_step AS ai_verify_step,
                    s.model_used AS ai_model
                FROM findings f
                JOIN builds b ON b.id = f.build_id
                {join_tools}
                LEFT JOIN finding_ai_solutions s
                  ON s.build_id = f.build_id
                 AND COALESCE(s.file_path, '') = COALESCE(f.file_path, '')
                 AND COALESCE(s.line_no, -1) = COALESCE(f.line, -1)
                 AND COALESCE(s.cve, '') = COALESCE(f.cve, '')
                WHERE b.build_name = ? AND b.build_number = ?
            """
            rows = c.execute(query, (job_name, int(build_number))).fetchall()
            return pd.DataFrame(rows, columns=cols)
    except sqlite3.Error:
        return pd.DataFrame(columns=cols)


def enrich_remediation(row) -> str:
    ai_fix = str(row.get("ai_fix_summary") or "").strip()
    if ai_fix and ai_fix != "None":
        return ai_fix
    rem = str(row.get("remediation") or "").strip()
    desc = str(row.get("description") or "").lower()
    for code, fix in PSALM_FIX.items():
        if f"psalm.dev/{code}" in rem:
            return f"{fix} ({rem})"
    if "tainted file" in desc:
        base = "Restrict file path to allowlisted directory; avoid direct user input in file sinks."
        return f"{base} ({rem})" if rem and rem != "None" else base
    if "tainted url" in desc:
        base = "Validate URL scheme/host before outbound request; block internal/metadata ranges."
        return f"{base} ({rem})" if rem and rem != "None" else base
    return rem if rem and rem != "None" else "Validate & sanitize untrusted input before sink."


@st.cache_data(ttl=30)
def run_pipeline_cached(mode: str, target: str, job_name: str, build_number: int):
    if mode == "sqlite":
        return pipeline.invoke({"db_path": target, "job_name": job_name, "build_number": build_number})
    return pipeline.invoke({"report_dir": target})


@st.cache_data(ttl=60)
def history_fs(job_builds_tuple, upto):
    rows = []
    for n, rdir in sorted(job_builds_tuple, key=lambda x: x[0], reverse=True):
        if n > upto:
            continue
        counts, read = dict.fromkeys(ORDER, 0), 0
        for name, tool in FILES.items():
            try:
                found, _ = parse(tool, (Path(rdir) / name).read_bytes())
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
            read += 1
            for f in found.values():
                sev = "Informational" if f["severity"] == "Info" else f["severity"]
                if sev in counts:
                    counts[sev] += 1
        if read:
            rows.append({"build": n, **counts})
        if len(rows) == 10:
            break
    return rows[::-1]


def select_job(job_name, first_build_key):
    st.session_state["selected_job"] = job_name
    st.session_state["selected_build_key"] = first_build_key
    st.session_state["nav_page"] = "All Jobs"


def open_build(job_name, build_key, target_page):
    st.session_state["selected_job"] = job_name
    st.session_state["selected_build_key"] = build_key
    st.session_state["nav_page"] = target_page


jobs_map = list_jobs_sqlite(SQLITE_DB_DIR)
use_sqlite = len(jobs_map) > 0
if not use_sqlite:
    jobs_map = list_jobs_fs(BUILDS)

if not jobs_map:
    st.error(f"No SQLite DBs in {SQLITE_DB_DIR} and no builds in {BUILDS}")
    st.stop()

if "*" not in _allowed_jobs:
    _allowed_set = {j.strip().lower() for j in _allowed_jobs}
    jobs_map = {k: v for k, v in jobs_map.items() if str(k).strip().lower() in _allowed_set}

job_names = list(jobs_map.keys())
if not job_names:
    st.error("No Jenkins jobs assigned to your account.")
    st.stop()

if st.session_state.get("selected_job") not in jobs_map:
    st.session_state["selected_job"] = job_names[0]

# ---------- SIDEBAR ----------
st.sidebar.markdown(
    f'<div class="brand">{logo_html()}<span>Enterprise DevSecOps</span></div>',
    unsafe_allow_html=True,
)
selected_job = st.sidebar.selectbox(
    "Repository / Job",
    job_names,
    key="selected_job",
    format_func=lambda jn: f"{jn} ({len(jobs_map[jn])})",
)
job_builds = jobs_map[selected_job]
build_by_key = {b["key"]: b for b in job_builds}
if st.session_state.get("selected_build_key") not in build_by_key:
    st.session_state["selected_build_key"] = job_builds[0]["key"]

selected_build_key = st.sidebar.selectbox(
    "Build Run",
    list(build_by_key.keys()),
    key="selected_build_key",
    format_func=lambda k: f"#{build_by_key[k]['build_number']} · {build_by_key[k]['status']}",
)

if st.session_state.get("nav_page") not in PAGES:
    st.session_state["nav_page"] = "Executive Overview"


_nav_pages = [p for p in PAGES if p in (_auth_user.get("pages") or PAGES)]
if _role == "admin" and "User Management" not in _nav_pages:
    _nav_pages.append("User Management")
if _role != "admin":
    _nav_pages = [p for p in _nav_pages if p != "User Management"]
if not _nav_pages:
    _nav_pages = ["Executive Overview"]
page = st.sidebar.radio("Navigation", _nav_pages, key="nav_page", label_visibility="collapsed")
st.sidebar.markdown(
    f'<div class="sidefoot">SOURCE: {"SQLite Unified DB" if use_sqlite else "Filesystem"}<br>'
    "ENGINE: LangGraph + Ollama<br>"
    "POLICY: EPSS + CISA KEV</div>",
    unsafe_allow_html=True,
)

sel = build_by_key[selected_build_key]
build_no = sel["build_number"]
build_status = sel["status"]
branch = sel.get("branch") or "-"
sel_key = (selected_job, selected_build_key)

if st.session_state.get("sel_key") != sel_key:
    st.session_state["sel_key"] = sel_key
    st.session_state.pop("summary", None)

now = datetime.now(IST).strftime("%d %b %Y, %H:%M IST")
db_label = f"{sel['db_stem']}.db" if use_sqlite else "filesystem"

top_left, top_right = st.columns([3.6, 0.85])
with top_left:
    st.markdown(
        f'<div class="ent-topbar">'
        f'<div><div class="ent-title">DFOS Security Console</div>'
        f'<div class="ent-meta">{escape(selected_job)} &nbsp;/&nbsp; Build #{build_no} &nbsp;/&nbsp; '
        f'branch: {escape(branch)} &nbsp;/&nbsp; {now}</div></div>'
        f'<div class="ent-badges">{status_badge(build_status)}'
        f'<span class="badge">DB: {escape(db_label)}</span>'
        f'<span class="badge">{len(job_names)} Active Jobs</span></div></div>',
        unsafe_allow_html=True,
    )
with top_right:
    st.markdown('<div class="logout-slot">', unsafe_allow_html=True)
    render_logout_button(top_right, key="top_right_logout_btn")
    st.markdown('</div>', unsafe_allow_html=True)

# ---------- ALL JOBS ----------
if page == "All Jobs":
    cols = st.columns(min(3, max(1, len(job_names))))
    for idx, jn in enumerate(job_names):
        blist = jobs_map[jn]
        latest = blist[0]
        is_active = "active" if jn == selected_job else ""
        findings_txt = f"{latest['total_findings']:,}" if latest.get("total_findings") is not None else "-"
        with cols[idx % len(cols)]:
            st.markdown(
                f'<div class="jobcard {is_active}">'
                f'<div style="display:flex;justify-content:space-between;align-items:center">'
                f'<span class="jn">{escape(jn)}</span>{status_badge(latest["status"])}</div>'
                f'<div class="jm">Runs: <b>{len(blist)}</b> &nbsp;·&nbsp; Latest: <b>#{latest["build_number"]}</b><br>'
                f'Findings: <b>{findings_txt}</b> &nbsp;·&nbsp; Last Scan: {escape(latest.get("scan_time") or "-")}</div></div>',
                unsafe_allow_html=True,
            )
            st.button(
                f"Inspect {jn}" if jn != selected_job else f"Selected · {jn}",
                key=f"job_btn_{idx}_{jn}",
                type="primary" if jn == selected_job else "secondary",
                width="stretch",
                on_click=select_job,
                args=(jn, latest["key"]),
            )

    st.markdown(f"#### Build History — `{selected_job}`")
    rows_tbl = [
        {
            "Build": f"#{b['build_number']}",
            "Status": b["status"],
            "Total": b.get("total_findings", 0),
            "Critical": b.get("Critical", 0),
            "High": b.get("High", 0),
            "Medium": b.get("Medium", 0),
            "Scan Time": b.get("scan_time") or "-",
        }
        for b in job_builds
    ]
    st.dataframe(pd.DataFrame(rows_tbl), hide_index=True, width="stretch")
    c_a, c_b = st.columns([1, 1])
    c_a.button(
        "Open Executive Overview",
        type="primary",
        width="stretch",
        on_click=open_build,
        args=(selected_job, selected_build_key, "Executive Overview"),
    )
    c_b.button(
        "Open Findings Triage",
        width="stretch",
        on_click=open_build,
        args=(selected_job, selected_build_key, "Findings Triage"),
    )
    st.stop()

# ---------- Load build data ----------
if use_sqlite:
    invoke_args = {"db_path": sel["db_path"], "job_name": selected_job, "build_number": build_no}
    data = run_pipeline_cached("sqlite", sel["db_path"], selected_job, int(build_no))
    same_job_builds = sorted(
        [b for b in job_builds if b["build_number"] <= build_no],
        key=lambda b: b["build_number"],
    )
    trend = [
        {
            "build": b["build_number"],
            "Critical": b["Critical"],
            "High": b["High"],
            "Medium": b["Medium"],
            "Low": b["Low"],
            "Informational": b["Informational"],
        }
        for b in same_job_builds[-10:]
    ]
else:
    invoke_args = {"report_dir": sel["report_dir"]}
    data = run_pipeline_cached("fs", sel["report_dir"], selected_job, int(build_no))
    jb_tuple = tuple((b["build_number"], b["report_dir"]) for b in job_builds)
    trend = history_fs(jb_tuple, build_no)

findings, status = data["findings"], data["status"]
count = {s: sum(f["severity"] == s for f in findings) for s in ORDER}
kev_total = sum(1 for f in findings if f.get("kev"))
high_epss = sum(1 for f in findings if f.get("epss") is not None and float(f["epss"]) >= 0.2)
cve_total = sum(1 for f in findings if str(f.get("cve") or "").upper().startswith("CVE-"))
posture_score, posture_grade = compute_posture_score(count, kev_total)

df = pd.DataFrame(
    findings,
    columns=[
        "tool", "severity", "title", "file_path", "line",
        "cve", "epss", "kev", "cwe", "description", "remediation",
    ],
)

ai_sol_df = (
    load_finding_ai_solutions_df(sel["db_path"], selected_job, int(build_no))
    if use_sqlite and sel.get("db_path")
    else pd.DataFrame()
)
ai_sol_count = int(ai_sol_df["ai_fix_summary"].notna().sum()) if not ai_sol_df.empty else 0

# ---------- EXECUTIVE OVERVIEW ----------
if page == "Executive Overview":
    kcols = st.columns(5)
    kcols[0].markdown(
        f'<div class="kpi score"><div class="kpi-k">Posture Score</div>'
        f'<div class="kpi-v">{posture_score}<span style="font-size:16px;color:#94a3b8">/100</span></div>'
        f'<div class="kpi-d">Grade {posture_grade} · {kev_total} KEV</div></div>',
        unsafe_allow_html=True,
    )
    for col, sev, cls in zip(kcols[1:], SEV_ORDER, ["crit", "high", "med", "low"]):
        delta = "No baseline"
        if len(trend) > 1:
            d = trend[-1][sev] - trend[-2][sev]
            delta = f"+{d} vs #{trend[-2]['build']}" if d > 0 else f"{d} vs #{trend[-2]['build']}"
        col.markdown(
            f'<div class="kpi {cls}"><div class="kpi-k">{sev}</div>'
            f'<div class="kpi-v">{count[sev]:,}</div>'
            f'<div class="kpi-d">{delta}</div></div>',
            unsafe_allow_html=True,
        )

    st.markdown("")
    if not df.empty:
        st.markdown(
            '<div class="panel"><div class="panel-hdr">'
            '<span class="panel-title">Severity × Scanner Heatmap</span>'
            '<span class="panel-sub">Color by Severity · Shade by Tool Count</span></div>',
            unsafe_allow_html=True,
        )
        tmp_df = df.assign(scanner=df["tool"].map(lambda t: NAMES.get(t, t)))
        _all_tool_keys = [
            "semgrep", "psalm", "gitleaks", "retire", "zap-dast", "epss-kev",
            "trivy", "trivy-sbom", "trivy-sbom-cdx", "syft-sbom", "syft-sbom-cdx",
        ]
        _extra_names = [
            NAMES.get(k, k) for k in (set(NAMES.keys()) | set(_all_tool_keys))
        ]
        _active_names = tmp_df["scanner"].value_counts().index.tolist()
        scanners_order = _active_names + [
            n for n in sorted(set(_extra_names)) if n not in _active_names
        ]
        grid = pd.MultiIndex.from_product([scanners_order, SEV_ORDER], names=["scanner", "severity"])
        heat_df = (
            tmp_df.groupby(["scanner", "severity"]).size()
            .reindex(grid, fill_value=0)
            .reset_index(name="count")
        )
        max_c = max(1, int(heat_df["count"].max()))
        heat_df["color"] = heat_df["severity"].map(COLORS)
        heat_df["opacity"] = heat_df["count"].apply(
            lambda v: 0.14 if v == 0 else max(0.35, min(1.0, (v / max_c) ** 0.45))
        )

        base = alt.Chart(heat_df).encode(
            x=alt.X("severity:N", sort=SEV_ORDER, axis=alt.Axis(title=None, labelAngle=0, labelFontSize=12)),
            y=alt.Y("scanner:N", sort=scanners_order, axis=alt.Axis(title=None, labelFontSize=12)),
            tooltip=["scanner", "severity", "count"],
        )
        rects = base.mark_rect(cornerRadius=4, stroke="#0f172a", strokeWidth=2).encode(
            color=alt.Color("color:N", scale=None),
            opacity=alt.Opacity("opacity:Q", legend=None),
        )
        labels = base.mark_text(baseline="middle", fontWeight="bold", fontSize=12).encode(
            text="count:Q",
            color=alt.condition(alt.datum.count == 0, alt.value("#94a3b8"), alt.value("#ffffff")),
        )
        st.altair_chart(rects + labels, width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    r1, r2 = st.columns([1.05, 1.0])
    if False:
            total_f = max(1, len(findings))
            st.markdown(
                '<div class="panel"><div class="panel-hdr"><span class="panel-title">Exploitability Funnel</span>'
                '<span class="panel-sub">EPSS / KEV</span></div>'
                f'<div class="funnel-row"><span class="funnel-lbl">Total Findings</span>'
                f'<div class="funnel-bar-bg"><div class="funnel-bar" style="width:100%;background:#3b82f6"></div></div>'
                f'<span class="funnel-num">{len(findings)}</span></div>'
                f'<div class="funnel-row"><span class="funnel-lbl">With CVE ID</span>'
                f'<div class="funnel-bar-bg"><div class="funnel-bar" style="width:{min(100, cve_total*100/total_f):.1f}%;background:#6366f1"></div></div>'
                f'<span class="funnel-num">{cve_total}</span></div>'
                f'<div class="funnel-row"><span class="funnel-lbl">EPSS ≥ 20%</span>'
                f'<div class="funnel-bar-bg"><div class="funnel-bar" style="width:{min(100, high_epss*100/total_f):.1f}%;background:#f97316"></div></div>'
                f'<span class="funnel-num">{high_epss}</span></div>'
                f'<div class="funnel-row"><span class="funnel-lbl">CISA KEV</span>'
                f'<div class="funnel-bar-bg"><div class="funnel-bar" style="width:{min(100, max(3 if kev_total else 0, kev_total*100/total_f)):.1f}%;background:#ef4444"></div></div>'
                f'<span class="funnel-num">{kev_total}</span></div></div>',
                unsafe_allow_html=True,
            )
    rows_html = ""
    for s in status:
        ok = s["result"].endswith("findings")
        cnt_txt = s["result"].replace(" findings", "") if ok else s["result"]
        bcls = "badge-ok" if ok else "badge-warn"
        rows_html += (
            f'<div class="ent-row"><span class="left">{escape(NAMES.get(s["tool"], s["tool"]))}</span>'
            f'<span class="right"><span class="badge {bcls}">{escape(cnt_txt)}</span></span></div>'
        )
    st.markdown(
        '<div class="panel"><div class="panel-hdr"><span class="panel-title">Scanner Coverage</span>'
        f'<span class="panel-sub">{len(status)} tools</span></div>'
        f'<div class="cov-grid">{rows_html or "<div class=panel-sub>No scanners reported.</div>"}</div></div>',
        unsafe_allow_html=True,
    )

    left, right = st.columns([1.75, 1.0])
    with left:
        if False and findings:
            f = findings[0]
            rem_text = enrich_remediation(f)
            st.markdown(
                f'<div class="tf-box"><div class="tf-hdr">'
                f'<span class="tf-title">Priority #1: {escape(f["title"])}</span>'
                f'<span class="badge badge-crit">{escape(f["severity"])}</span></div>'
                f'<div class="tf-body"><div>'
                f'<div class="tf-k">Asset / Location</div>'
                f'<div class="tf-v"><code>{escape(str(f.get("file_path") or "-"))}:{escape(str(f.get("line") or "-"))}</code></div>'
                f'<div class="tf-k" style="margin-top:10px">Source</div>'
                f'<div class="tf-v">{escape(NAMES.get(f["tool"], f["tool"]))}</div>'
                f'</div><div>'
                f'<div class="tf-k">Remediation</div>'
                f'<div class="tf-v">{escape(rem_text[:420])}</div>'
                f'</div></div></div>',
                unsafe_allow_html=True,
            )
            if False:
                            st.button(
                                f"Open Remediation Queue ({len(findings):,} findings)",
                                type="primary",
                                on_click=open_build,
                                args=(selected_job, selected_build_key, "Findings Triage"),
                            )
    if False:
        with right:
            st.markdown(
                '<div class="panel"><div class="panel-hdr"><span class="panel-title">AI Triage (Ollama)</span>'
                f'<span class="panel-sub">{ai_sol_count} auto-solutions</span></div>',
                unsafe_allow_html=True,
            )
            try:
                model = st.selectbox("Model", sorted(models(), key=lambda m: not m.startswith("llama")))
                if st.button("Run AI Triage", type="primary", disabled=(not findings) or (not _can_edit), width="stretch"):
                    with st.spinner("Running LangGraph + Ollama triage..."):
                        st.session_state.summary = pipeline.invoke({"model": model, **invoke_args})["summary"]
                    run_pipeline_cached.clear()
                    load_finding_ai_solutions_df.clear()
                    st.rerun()
            except Exception as e:
                st.warning(f"Ollama unavailable: {type(e).__name__}")
            st.markdown("</div>", unsafe_allow_html=True)

            if "summary" in st.session_state:
                st.markdown(
                    f'<div class="panel"><div class="tf-v">{escape(st.session_state.summary).replace(chr(10), "<br>")}</div></div>',
                    unsafe_allow_html=True,
                )

            result = load_build_analysis(sel["db_path"], selected_job, int(build_no)) if use_sqlite and sel.get("db_path") else {}
            if result:
                df_ai = pd.DataFrame([
                    {"Field": "Root Cause", "Value": result.get("root_cause", "-")},
                    {"Field": "Security Impact", "Value": result.get("security_impact", "-")},
                    {"Field": "Recommendation", "Value": result.get("recommendation", "-")},
                    {"Field": "AI Priority", "Value": result.get("ai_priority", "-")},
                    {"Field": "Confidence", "Value": result.get("confidence", "-")},
                ])
                st.subheader("AI Security Analysis")
                st.table(_clean_triage_df(df_ai))

# ---------- FINDINGS TRIAGE ----------
elif page == "Findings Triage":
    analysis_obj = load_build_analysis(sel["db_path"], selected_job, int(build_no)) if use_sqlite and sel.get("db_path") else {}
    if analysis_obj:
        with st.expander("AI Remediation Plan", expanded=True):
            m1, m2 = st.columns([1, 3])
            m1.metric("AI Priority", analysis_obj.get("ai_priority", "High"))
            m2.markdown(f"**Root Cause:** {analysis_obj.get('root_cause', '-')}")
            st.markdown(f"**Security Impact:** {analysis_obj.get('security_impact', '-')}")
            st.markdown(f"**Recommended Fix:** {analysis_obj.get('recommendation', '-')}")

    f1, f2, f3 = st.columns([1.2, 1.2, 1.8])
    scanner_opts = sorted(
        set(df["tool"].dropna().astype(str).unique().tolist())
        | set(NAMES.keys())
        | {"gitleaks", "retire", "zap-dast", "epss-kev", "psalm", "semgrep",
           "trivy", "trivy-sbom", "trivy-sbom-cdx", "syft-sbom", "syft-sbom-cdx"}
    )
    tools = f1.multiselect("Scanner", scanner_opts)
    sevs = f2.multiselect("Severity", ORDER, default=ORDER)
    query = f3.text_input("Search CVE, rule, or file path", placeholder="e.g. CVE-2026, TaintedSql, PHPExcel")
    filtered = df[df.severity.isin(sevs or ORDER) & df.tool.isin(tools or df.tool.unique())]
    if query.strip():
        q = query.strip().lower()
        filtered = filtered[
            filtered["title"].fillna("").str.lower().str.contains(q, regex=False)
            | filtered["file_path"].fillna("").str.lower().str.contains(q, regex=False)
            | filtered["cve"].fillna("").str.lower().str.contains(q, regex=False)
        ]

    view_df = filtered.copy()
    if not view_df.empty:
        if not ai_sol_df.empty:
            sol_map = (
                ai_sol_df.dropna(subset=["ai_fix_summary"])
                .assign(
                    _fp=lambda x: x["file_path"].fillna(""),
                    _ln=lambda x: pd.to_numeric(x["line"], errors="coerce").fillna(-1).astype(int),
                    _cve=lambda x: x["cve"].fillna(""),
                )
                .drop_duplicates(subset=["_fp", "_ln", "_cve"], keep="last")
            )
            view_df = view_df.assign(
                _fp=view_df["file_path"].fillna(""),
                _ln=pd.to_numeric(view_df["line"], errors="coerce").fillna(-1).astype(int),
                _cve=view_df["cve"].fillna(""),
            ).merge(
                sol_map[["_fp", "_ln", "_cve", "ai_root_cause", "ai_fix_summary", "ai_code_patch", "ai_verify_step", "ai_model"]],
                on=["_fp", "_ln", "_cve"],
                how="left",
            ).drop(columns=["_fp", "_ln", "_cve"])
        else:
            for col in ("ai_root_cause", "ai_fix_summary", "ai_code_patch", "ai_verify_step", "ai_model"):
                view_df[col] = None

        view_df["remediation"] = view_df.apply(enrich_remediation, axis=1)
        dev_cols = [
            "file_path", "line", "severity", "tool", "remediation",
            "ai_code_patch", "ai_verify_step", "ai_root_cause",
            "title", "description", "cve", "cwe", "epss", "kev", "ai_model",
        ]
        view_df = view_df[[c for c in dev_cols if c in view_df.columns] + [c for c in view_df.columns if c not in dev_cols]]
        _drop_cols = [
            "remediation", "Remediation / Fix",
            "ai_code_patch", "AI Code Patch",
            "ai_verify_step", "AI Verify Step",
            "ai_root_cause", "AI Root Cause",
            "ai_model", "ai_fix_summary",
            "cve", "epss", "kev",
        ]
        view_df = view_df.drop(columns=[c for c in _drop_cols if c in view_df.columns])


    st.caption(f"Showing {len(filtered):,} of {len(df):,} findings · {ai_sol_count:,} AI solutions matched")
    st.dataframe(
        view_df,
        hide_index=True,
        width="stretch",
        height=560,
        column_config={k: v for k, v in ({
            "file_path": st.column_config.TextColumn("File", width="large"),
            "line": st.column_config.NumberColumn("Line", width="small"),
            "severity": st.column_config.TextColumn("Severity", width="small"),
            "remediation": st.column_config.TextColumn("Remediation / Fix", width="large"),
            "ai_code_patch": st.column_config.TextColumn("AI Code Patch", width="large"),
            "ai_verify_step": st.column_config.TextColumn("AI Verify Step", width="medium"),
            "ai_root_cause": st.column_config.TextColumn("AI Root Cause", width="medium"),
            "epss": st.column_config.ProgressColumn("EPSS", min_value=0.0, max_value=1.0, format="%.1f%%"),
        }).items() if k in view_df.columns},
    )

    # REMOVED_DEV_CSV_BTN: if not view_df.empty:
    # REMOVED_DEV_CSV_BTN: export_cols = [
    # REMOVED_DEV_CSV_BTN: c for c in ["file_path", "line", "severity", "tool", "remediation", "ai_code_patch", "ai_verify_step", "cve"]
    # REMOVED_DEV_CSV_BTN: if c in view_df.columns
    # REMOVED_DEV_CSV_BTN: ]
    # REMOVED_DEV_CSV_BTN: st.download_button(
    # REMOVED_DEV_CSV_BTN: "Download Dev Remediation CSV",
    # REMOVED_DEV_CSV_BTN: view_df[export_cols].to_csv(index=False).encode("utf-8"),
    # REMOVED_DEV_CSV_BTN: f"{selected_job}_{build_no}_remediation.csv",
    # REMOVED_DEV_CSV_BTN: mime="text/csv",
    # REMOVED_DEV_CSV_BTN: )

# ---------- SCA & SBOM ----------
elif page == "AI Analysis":
    st.subheader("AI Analysis & Resolution (Live — DB Not Modified)")

    import json as _json
    import urllib.request as _req

    db_path = "/opt/jenkins-sqlite/dbs/dfos-security.db"
    _sel = build_by_key.get(selected_build_key, {}) if "build_by_key" in globals() else {}
    _job = selected_job if "selected_job" in globals() else _sel.get("build_name")
    _build_id = _sel.get("id") or _sel.get("build_id")
    _build_num = _sel.get("build_number")

    st.caption(f"Job: `{_job}`  |  Build: `#{_build_num}`  |  DB build_id: `{_build_id}`  |  Mode: Read-only (no DB write)")

    if _build_id is None:
        st.error("Build ID resolve nahi hua. Sidebar se build dobara select karo.")
    else:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)

        db_tools = [
            r[0] for r in conn.execute(
                """
                SELECT DISTINCT COALESCE(t.tool_key, 'unknown')
                FROM findings f
                LEFT JOIN tools t ON t.id = f.tool_id
                WHERE f.build_id = ?
                ORDER BY 1
                """,
                (int(_build_id),),
            ).fetchall()
        ]
        tool_options = ["All Tools"] + db_tools

        c_model, c_tool, c_sev, c_limit, c_btn = st.columns([2, 2, 1.5, 1, 2])
        _model = c_model.selectbox(
            "Ollama Model",
            ["llama3.2:3b", "qwen2.5-coder:7b", "gemma3:4b", "gemma2:2b"],
            key="ai_btn_model",
        )
        _tool_filter = c_tool.selectbox("Tool", tool_options, key="ai_tool_filter")
        _sev_scope = c_sev.selectbox("Severity", ["CRITICAL,HIGH", "ALL"], key="ai_sev_scope")
        _limit = c_limit.number_input("Max", min_value=1, max_value=50, value=10, step=1, key="ai_btn_limit")
        _run = c_btn.button("Run AI Analysis for this Build", type="primary", disabled=not _can_edit, width="stretch")

        state_key = f"ai_live_results::{int(_build_id)}::{_tool_filter}::{_sev_scope}::{_model}"
        if "ai_live_store" not in st.session_state:
            st.session_state["ai_live_store"] = {}

        if _run:
            where_parts = ["f.build_id = ?"]
            params_pending = [int(_build_id)]
            if str(_sev_scope).upper() != "ALL":
                where_parts.append("UPPER(f.severity) IN ('CRITICAL', 'HIGH')")
            if _tool_filter != "All Tools":
                where_parts.append("LOWER(trim(COALESCE(t.tool_key, ''))) = LOWER(trim(?))")
                params_pending.append(_tool_filter)
            params_pending.append(int(_limit))

            rows = conn.execute(
                f"""
                SELECT
                    f.id,
                    f.severity,
                    COALESCE(t.tool_key, 'unknown') AS tool,
                    f.title AS vulnerability,
                    f.file_path,
                    f.line,
                    f.description
                FROM findings f
                LEFT JOIN tools t ON t.id = f.tool_id
                WHERE {" AND ".join(where_parts)}
                ORDER BY
                    CASE UPPER(f.severity) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END,
                    CASE WHEN f.file_path LIKE '%vendor/%' OR f.file_path LIKE '%PHPExcel%' THEN 2 ELSE 0 END,
                    f.id ASC
                LIMIT ?
                """,
                tuple(params_pending),
            ).fetchall()

            if not rows:
                st.warning("Is filter ke liye SQLite mein koi finding nahi mili.")
                st.session_state["ai_live_store"][state_key] = []
            else:
                prog = st.progress(0, text=f"0/{len(rows)} scanned...")
                results = []
                for idx_i, row in enumerate(rows, start=1):
                    fid, sev, tool_key, title, fpath, line, desc = row
                    prompt = (
                        "No intro text. Output ONLY these 3 lines:\n"
                        "Risk: <true-positive|likely-fp|vendor-noise|remove-or-exclude>\n"
                        "Fix: <1 concrete remediation>\n"
                        "Verify: <1 concrete check>\n"
                        "Rule: assets/zohoapi is app code, not vendor-noise.\n"
                        f"Finding: tool={tool_key}, severity={sev}, title={title}, file={fpath}:{line}, desc={desc}"
                    )
                    payload = _json.dumps({
                        "model": _model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"num_predict": 120, "temperature": 0.1},
                    }).encode("utf-8")
                    try:
                        req = _req.Request(
                            "http://127.0.0.1:11434/api/generate",
                            data=payload,
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with _req.urlopen(req, timeout=180) as resp:
                            ans = (_json.loads(resp.read().decode("utf-8")).get("response") or "").strip()
                    except Exception as e:
                        ans = f"ERROR: {e}"
                        st.warning(f"Finding ID {fid} fail hua: {e}")

                    results.append({
                        "id": fid,
                        "severity": sev,
                        "tool": tool_key,
                        "vulnerability": title,
                        "file_path": fpath,
                        "line": line,
                        "description": desc or "",
                        "ai_resolution": ans,
                    })
                    prog.progress(idx_i / len(rows), text=f"{idx_i}/{len(rows)} scanned (ID {fid})")

                st.session_state["ai_live_store"][state_key] = results
                st.success(f"Done! {len(results)} findings live scan hui (SQLite mein kuch save nahi kiya gaya).")

        conn.close()

        live_rows = st.session_state["ai_live_store"].get(state_key, [])
        if not live_rows:
            pass
        else:
            ai_df = pd.DataFrame(live_rows)
            m1, m2, m3 = st.columns(3)
            m1.metric("Live Scanned", len(ai_df))
            m2.metric("Critical", int((ai_df["severity"].astype(str).str.upper() == "CRITICAL").sum()))
            m3.metric("High", int((ai_df["severity"].astype(str).str.upper() == "HIGH").sum()))

            st.dataframe(
                ai_df[["id", "severity", "tool", "vulnerability", "file_path", "line", "ai_resolution"]],
                width="stretch",
                hide_index=True,
            )

            st.download_button(
                "Download Live AI Results (JSON)",
                data=_json.dumps(live_rows, indent=2, ensure_ascii=False),
                file_name=f"ai_live_{_job}_{_build_num}_{_tool_filter}.json",
                mime="application/json",
            )

            st.markdown("### Vulnerability & AI Solution")
            for _, r in ai_df.iterrows():
                with st.expander(f"[{r['severity']}] [{r['tool']}] {r['vulnerability']} — {r['file_path']}:{r['line']}"):
                    st.markdown(f"**Tool:** `{r['tool']}`  |  **ID:** `{r['id']}`")
                    if r.get("description"):
                        st.markdown(f"**Vulnerability:** {r['description']}")
                    st.markdown("**AI Solution:**")
                    st.code(str(r["ai_resolution"]).strip(), language="text")

elif page == "SCA & SBOM":
    sca_keys = {"trivy", "grype", "dependency-check", "composer", "npm", "pip"}
    sbom_keys = {"syft-sbom", "trivy-sbom", "sbom", "cdx", "spdx"}
    sca_rows, sbom_rows = [], []
    for f in findings:
        tkey = str(f.get("tool_key") or f.get("tool") or "").strip().lower()
        cve_val = str(f.get("cve") or "").strip().upper()
        if tkey in sbom_keys or "sbom" in tkey:
            sbom_rows.append(f)
        if tkey in sca_keys or (cve_val.startswith("CVE-") and tkey not in {"semgrep", "psalm", "zap-dast"}):
            sca_rows.append(f)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("SCA Items", len(sca_rows))
    c2.metric("SBOM Findings", len(sbom_rows))
    c3.metric("KEV Flagged", sum(1 for r in sca_rows if r.get("kev")))
    c4.metric("Unique CVEs", len({r.get("cve") for r in sca_rows if r.get("cve")}))

    tab_sca, tab_sbom = st.tabs(["SCA Vulnerabilities", "SBOM Inventory"])
    with tab_sca:
        q_sca = st.text_input("Filter package / CVE / file", key="sca_filter").strip().lower()
        view_sca = [
            {
                "tool": r.get("tool_key") or r.get("tool"),
                "severity": r.get("severity"),
                "cve": r.get("cve"),
                "epss": r.get("epss"),
                "kev": bool(r.get("kev")),
                "file_path": r.get("file_path"),
                "title": r.get("title"),
                "remediation": enrich_remediation(r),
            }
            for r in sca_rows if not q_sca or q_sca in str(r).lower()
        ]
        df_sca = pd.DataFrame(view_sca)
        st.dataframe(df_sca, width="stretch", hide_index=True, height=480)
        if not df_sca.empty:
            st.download_button(
                "Export SCA CSV",
                df_sca.to_csv(index=False).encode("utf-8"),
                f"{selected_job}_{build_no}_sca.csv",
                "text/csv",
            )

    with tab_sbom:
        sbom_rows_db = []
        if use_sqlite and sel.get("db_path"):
            try:
                with closing(sqlite3.connect(f"file:{sel['db_path']}?mode=ro", uri=True)) as _c:
                    if _c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sbom_components'").fetchone():
                        _c.row_factory = sqlite3.Row
                        sbom_rows_db = [dict(r) for r in _c.execute(
                            """SELECT sc.tool_key, sc.name, sc.version, sc.comp_type, sc.scope,
                                      sc.licenses, sc.is_direct_req, sc.req_constraint, sc.purl
                               FROM sbom_components sc JOIN builds b ON b.id = sc.build_id
                               WHERE b.build_name=? AND b.build_number=?
                               ORDER BY sc.tool_key, sc.is_direct_req DESC, sc.name""",
                            (selected_job, int(build_no)),
                        ).fetchall()]
            except sqlite3.Error as _e:
                st.warning(f"SBOM DB read issue: {_e}")

        sbom_source = "SQLite"
        if not sbom_rows_db:
            search_roots = [
                Path(os.getenv("SECURITY_REPORTS_DIR", "/var/www/html/security")),
                Path(f"/var/lib/jenkins/workspace/{selected_job}/reports"),
                Path(f"/var/lib/jenkins/workspace/{selected_job}"),
            ]
            base_sec = Path(os.getenv("SECURITY_REPORTS_DIR", "/var/www/html/security"))
            job_roots = [
                base_sec / selected_job / str(build_no),
                base_sec / selected_job,
                Path(f"/var/lib/jenkins/workspace/{selected_job}/reports"),
                Path(f"/var/lib/jenkins/workspace/{selected_job}"),
            ]
            candidate_files = []
            for root in job_roots:
                if not root.exists():
                    continue
                for pat in ("*sbom*.json", "*syft*.json", "*.cdx.json"):
                    candidate_files.extend(root.rglob(pat))

            seen_keys = set()
            for jf in sorted(set(candidate_files))[:20]:
                try:
                    data = json.loads(jf.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                fname = jf.name.lower()
                tool_key = "syft-sbom" if "syft" in fname else ("trivy-sbom" if "trivy" in fname else "cyclonedx-sbom")
                comps = data.get("components") or []
                items = [
                    (
                        f"{c.get('group')}/{c.get('name')}" if c.get("group") else (c.get("name") or ""),
                        c.get("version") or "",
                        c.get("type") or "library",
                        c.get("purl") or "",
                        ", ".join(
                            (x.get("license", {}) or {}).get("id") or (x.get("license", {}) or {}).get("name") or ""
                            for x in (c.get("licenses") or []) if isinstance(x, dict)
                        ),
                    )
                    for c in comps if isinstance(c, dict)
                ] if comps else [
                    (
                        a.get("name") or "",
                        a.get("version") or "",
                        a.get("type") or "library",
                        a.get("purl") or "",
                        ", ".join(x.get("value", "") for x in (a.get("licenses") or []) if isinstance(x, dict)),
                    )
                    for a in (data.get("artifacts") or []) if isinstance(a, dict)
                ]
                for name, ver, ctype, purl, lics in items:
                    k = (tool_key, name, ver, purl)
                    if name and k not in seen_keys:
                        seen_keys.add(k)
                        sbom_rows_db.append({
                            "tool_key": tool_key, "name": name, "version": ver,
                            "comp_type": ctype, "scope": "required", "licenses": lics,
                            "is_direct_req": 0, "req_constraint": "", "purl": purl,
                        })
            if sbom_rows_db:
                sbom_source = "JSON fallback"

        f1, f2, f3 = st.columns([2, 1, 1])
        q_sbom = f1.text_input("Filter component", key="sbom_filter").strip().lower()
        tool_opts = ["All"] + sorted({str(r.get("tool_key") or "").strip() for r in sbom_rows_db if r.get("tool_key")})
        tool_pick = f2.selectbox("Tool", tool_opts, key="sbom_tool_pick")
        direct_only = f3.checkbox("Direct only", key="sbom_direct_only")
        if sbom_rows_db:
            filtered_sbom = [
                r for r in sbom_rows_db
                if (tool_pick == "All" or str(r.get("tool_key") or "").lower() == str(tool_pick).lower())
                and (not direct_only or int(r.get("is_direct_req") or 0) == 1)
                and (not q_sbom or q_sbom in json.dumps(r, default=str).lower())
            ]
            df_sbom = pd.DataFrame(filtered_sbom)
            suffix = " (JSON fallback)" if sbom_source == "JSON fallback" else ""
            st.caption(f"Showing {len(df_sbom)} of {len(sbom_rows_db)} SBOM components{suffix}")
            st.dataframe(df_sbom, width="stretch", hide_index=True, height=500)
            if not df_sbom.empty:
                st.download_button(
                    "Export SBOM CSV",
                    df_sbom.to_csv(index=False).encode("utf-8"),
                    f"{selected_job}_{build_no}_sbom_components.csv",
                    "text/csv",
                )
        else:
            st.info("No SBOM components indexed for this build.")

# ---------- THREAT INTEL ----------
elif page == "Threat Intel":
    db_file = Path(SQLITE_DB_DIR) / "dfos-security.db"
    if not db_file.exists():
        st.warning(f"Database not found: {db_file}")
        st.stop()
    with closing(sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)) as c:
        c.row_factory = sqlite3.Row
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='threat_intel'").fetchone():
            st.info("`threat_intel` table not found.")
            st.stop()
        ti_rows = [dict(r) for r in c.execute(
            "SELECT source, item_id, title, severity, epss, kev, published_at, url, summary, fetched_at "
            "FROM threat_intel ORDER BY kev DESC, COALESCE(epss, 0) DESC, published_at DESC"
        ).fetchall()]
        app_cves = {
            r[0] for r in c.execute("SELECT DISTINCT UPPER(cve) FROM findings WHERE cve LIKE 'CVE-%'").fetchall()
            if r[0]
        }

    tdf = pd.DataFrame(ti_rows)
    if tdf.empty:
        st.info("No Threat Intel rows yet.")
        st.stop()
    tdf["in_our_app"] = tdf["item_id"].str.upper().isin(app_cves)
    tdf["epss_pct"] = tdf["epss"].apply(lambda x: f"{x*100:.1f}%" if pd.notna(x) else "-")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Intel Items", f"{len(tdf):,}")
    k2.metric("CISA KEV", int(tdf["kev"].sum()))
    k3.metric("Matched in App", int(tdf["in_our_app"].sum()))
    k4.metric("Last Sync", fmt_utc_short(tdf["fetched_at"].max()))

    matched = tdf[tdf["in_our_app"]]
    if not matched.empty:
        st.error(f"{len(matched)} Threat Intel CVE(s) match findings in DFOS.")
        st.dataframe(
            matched[["source", "item_id", "severity", "epss_pct", "kev", "title", "url"]],
            hide_index=True,
            width="stretch",
            column_config={"url": st.column_config.LinkColumn("Reference")},
        )

    f1, f2, f3 = st.columns([1.4, 1.0, 1.6])
    srcs = sorted(tdf["source"].unique().tolist())
    sel_src = f1.multiselect("Source", srcs, default=srcs)
    only_kev = f2.checkbox("Only CISA KEV", value=False)
    q_ti = f3.text_input("Search CVE / keyword", placeholder="e.g. dompdf, CVE-2026")
    view = tdf[tdf["source"].isin(sel_src or srcs)]
    if only_kev:
        view = view[view["kev"] == 1]
    if q_ti.strip():
        q = q_ti.strip().lower()
        view = view[
            view["item_id"].fillna("").str.lower().str.contains(q, regex=False)
            | view["title"].fillna("").str.lower().str.contains(q, regex=False)
            | view["summary"].fillna("").str.lower().str.contains(q, regex=False)
        ]
    st.caption(f"Showing {len(view):,} of {len(tdf):,} items")
    st.dataframe(
        view[["source", "item_id", "severity", "epss_pct", "kev", "published_at", "title", "url"]],
        hide_index=True,
        width="stretch",
        height=520,
        column_config={"url": st.column_config.LinkColumn("Reference")},
    )

# ---------- REPORTS ----------
elif page == "Reports":
    import pandas as pd
    _findings = locals().get("findings")
    if _findings is None:
        _findings = []
    _df = locals().get("df")
    if _df is None or not isinstance(_df, pd.DataFrame):
        _df = pd.DataFrame(_findings)
    _branch = (
        locals().get("branch")
        or (sel.get("branch") if isinstance(locals().get("sel"), dict) else None)
        or "-"
    )
    _now = locals().get("now") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    st.markdown("#### Export Security Artifacts")
    table = _df.to_html(index=False, escape=True)
    safe_job = re.sub(r"[^a-zA-Z0-9._-]+", "_", selected_job)
    page_html = (
        f"<meta charset='utf-8'><h1>DFOS Security Report</h1>"
        f"<p>Job: {escape(selected_job)} | Build #{build_no} | Branch: {escape(str(_branch))} | {escape(str(_now))}</p>"
        f"<style>td,th{{border:1px solid #999;padding:4px}}</style>{table}"
    )
    a, b, c = st.columns(3)
    a.download_button("HTML Report", page_html, f"dfos-{safe_job}-b{build_no}.html", "text/html", width="stretch")
    b.download_button("JSON Export", json.dumps(_findings, indent=1), f"findings-{safe_job}-b{build_no}.json", "application/json", width="stretch")
    safe = _df.map(lambda v: "'" + v if isinstance(v, str) and re.match(r"[=+\-@]", v) else v)
    c.download_button("CSV Export", safe.to_csv(index=False), f"findings-{safe_job}-b{build_no}.csv", "text/csv", width="stretch")



if page == "User Management":
    if _role != "admin":
        st.error("Admin access required.")
        st.stop()

    import json as _json

    st.markdown(
        """
        <style>
          .um-hdr{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid #1e293b}
          .um-title{font-size:20px;font-weight:700;color:#f8fafc;margin:0}
          .um-sub{font-size:12px;color:#94a3b8;margin-top:2px}
          .um-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:14px}
          .um-kpi{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:12px 14px}
          .um-kpi-l{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8}
          .um-kpi-v{font-size:22px;font-weight:700;color:#f8fafc;margin-top:4px;font-variant-numeric:tabular-nums}
          .um-card{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:14px 16px;margin-bottom:12px}
          .um-warn{background:#2b1116;border:1px solid #7f1d1d;border-radius:10px;padding:12px 14px;color:#fecaca;font-size:13px;margin-bottom:12px}
        </style>
        <div class="um-hdr">
          <div>
            <div class="um-title">Access &amp; User Management</div>
            <div class="um-sub">SQLite RBAC · Role presets, job/page scoping, password rotation &amp; audit trail</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with get_conn() as _conn:
        _users = [dict(r) for r in _conn.execute(
            "SELECT id, username, role, allowed_jobs_json, allowed_pages_json, is_active, last_login_at, updated_at FROM users ORDER BY id"
        ).fetchall()]
        _logs = [dict(r) for r in _conn.execute(
            "SELECT created_at, actor, action, target_user, details FROM rbac_audit_log ORDER BY id DESC LIMIT 100"
        ).fetchall()]

    _total_u = len(_users)
    _active_u = sum(1 for u in _users if int(u.get("is_active") or 0) == 1)
    _admins_u = sum(1 for u in _users if u.get("role") == "admin")
    _scoped_u = _total_u - _admins_u

    st.markdown(
        f"""
        <div class="um-kpis">
          <div class="um-kpi"><div class="um-kpi-l">Total Accounts</div><div class="um-kpi-v">{_total_u}</div></div>
          <div class="um-kpi"><div class="um-kpi-l">Active</div><div class="um-kpi-v">{_active_u}</div></div>
          <div class="um-kpi"><div class="um-kpi-l">Admins</div><div class="um-kpi-v">{_admins_u}</div></div>
          <div class="um-kpi"><div class="um-kpi-l">Scoped Users</div><div class="um-kpi-v">{_scoped_u}</div></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    def _fmt_list(raw, all_label):
        try:
            arr = _json.loads(raw or "[]")
        except Exception:
            return str(raw or "-")
        if "*" in arr:
            return all_label
        return ", ".join(str(x) for x in arr) if arr else "-"

    _pretty_users = [
        {
            "User": u["username"],
            "Role": u["role"],
            "Status": "Active" if int(u.get("is_active") or 0) == 1 else "Disabled",
            "Jobs": _fmt_list(u.get("allowed_jobs_json"), "All Jobs (*)"),
            "Pages": _fmt_list(u.get("allowed_pages_json"), "All Pages"),
            "Last Login": u.get("last_login_at") or "Never",
            "Updated": u.get("updated_at") or "-",
        }
        for u in _users
    ]
    st.markdown('<div class="um-card">', unsafe_allow_html=True)
    st.markdown("**Directory**")
    st.dataframe(_pretty_users, width="stretch", hide_index=True)
    st.markdown("</div>", unsafe_allow_html=True)

    _job_choices = ["*"] + sorted(list(jobs_map.keys())) if "jobs_map" in globals() else ["*", "dfos-devn", "dfos-qa", "dfos-prod", "devsecops"]
    _user_map = {u["username"]: u for u in _users}
    for _u in _users:
        try:
            for _j in _json.loads(_u.get("allowed_jobs_json") or "[]"):
                if _j and _j not in _job_choices:
                    _job_choices.append(_j)
        except Exception:
            pass

    _tab_edit, _tab_del, _tab_audit = st.tabs(["Create / Edit User", "Delete User", "Audit Log"])

    with _tab_edit:
        _preset = st.selectbox(
            "Load existing account to edit / rotate password",
            ["<new user>"] + list(_user_map.keys()),
            key="rbac_prefill_user",
        )
        _row = _user_map.get(_preset, {})
        _def_name = "" if _preset == "<new user>" else _preset
        _def_role = _row.get("role", "viewer")
        _def_active = bool(_row.get("is_active", 1))
        try:
            _def_jobs = [j for j in _json.loads(_row.get("allowed_jobs_json") or '["dfos-devn"]') if j in _job_choices] or ["dfos-devn"]
        except Exception:
            _def_jobs = ["dfos-devn"]
        try:
            _def_pages = [pg for pg in _json.loads(_row.get("allowed_pages_json") or '["Executive Overview","Findings Triage","Reports"]') if pg in ALL_PAGES] or ["Executive Overview"]
        except Exception:
            _def_pages = ["Executive Overview"]

        with st.form("rbac_upsert_user"):
            col_l, col_r = st.columns([1, 1.2], gap="large")
            with col_l:
                st.markdown("**Identity & Credentials**")
                u_name = st.text_input("Username", value=_def_name, placeholder="e.g. qa_lead")
                u_pass = st.text_input("Password", type="password", placeholder="Required for new user; blank keeps current")
                u_role = st.selectbox(
                    "Role",
                    ["viewer", "editor", "admin"],
                    index=["viewer", "editor", "admin"].index(_def_role),
                    help="viewer: read-only · editor: triage/AI actions · admin: full console + RBAC",
                )
                u_active = st.toggle("Account Enabled", value=_def_active)
            with col_r:
                st.markdown("**Scope & Permissions**")
                u_jobs = st.multiselect("Allowed Jobs (* = all jobs)", options=_job_choices, default=_def_jobs)
                u_pages = st.multiselect("Allowed Pages", ALL_PAGES, default=_def_pages)

            submitted_save = st.form_submit_button("Save Changes", type="primary")
            if submitted_save:
                jobs_list = ["*"] if "*" in u_jobs else (list(u_jobs) or ["dfos-devn"])
                try:
                    upsert_user(
                        actor=_auth_user["username"],
                        username=u_name,
                        password=u_pass or None,
                        role=u_role,
                        jobs=jobs_list,
                        pages=u_pages or ["Executive Overview"],
                        is_active=1 if u_active else 0,
                    )
                    st.success(f"Saved '{u_name}' ({u_role})")
                    st.rerun()
                except Exception as _err:
                    st.error(str(_err))

    with _tab_del:
        _candidates = [u for u in _user_map.keys() if u != _auth_user["username"]]
        if not _candidates:
            st.info("No secondary accounts available to remove.")
        else:
            st.markdown(
                '<div class="um-warn">Deleting a user removes their credentials from <code>rbac.db</code> permanently and records a <code>DELETE_USER</code> audit entry. To temporarily block access, disable the account in <strong>Create / Edit User</strong>.</div>',
                unsafe_allow_html=True,
            )
            with st.form("rbac_delete_user"):
                _target = st.selectbox("Target Account", _candidates)
                _trow = _user_map[_target]
                st.caption(f"Role: `{_trow.get('role')}` · Jobs: `{_fmt_list(_trow.get('allowed_jobs_json'), 'All Jobs (*)')}` · Last Login: `{_trow.get('last_login_at') or 'Never'}`")
                _confirm = st.checkbox(f"Confirm permanent deletion of '{_target}'")
                if st.form_submit_button("Delete Account", type="primary"):
                    if not _confirm:
                        st.error("Check the confirmation box before deleting.")
                    else:
                        try:
                            delete_user(actor=_auth_user["username"], username=_target)
                            st.success(f"Deleted '{_target}'")
                            st.rerun()
                        except Exception as _err:
                            st.error(str(_err))

    with _tab_audit:
        _actions = ["ALL"] + sorted({str(r.get("action") or "") for r in _logs if r.get("action")})
        _act_filter = st.selectbox("Filter by Event", _actions, key="rbac_audit_filter")
        _view_logs = _logs if _act_filter == "ALL" else [r for r in _logs if r.get("action") == _act_filter]
        st.dataframe(_view_logs[:50], width="stretch", hide_index=True)


st.markdown(
    """
    <style>
      [data-testid="stHeader"],
      [data-testid="stToolbar"],
      [data-testid="stDecoration"],
      .stAppDeployButton {
        pointer-events: none !important;
      }
      [data-testid="stHeader"] button,
      [data-testid="stToolbar"] button,
      .block-container,
      .block-container * {
        pointer-events: auto;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      .logout-slot {
        display: flex;
        justify-content: flex-end;
        align-items: center;
      }
      .st-key-top_right_logout_btn button,
      button[kind="secondary"]:has(p:only-child) {
        background: #16a34a !important;
        border: 1px solid #22c55e !important;
        color: #f8fafc !important;
        font-weight: 600 !important;
        font-size: 12px !important;
        line-height: 1.1 !important;
        padding: 5px 12px !important;
        min-height: 30px !important;
        height: 30px !important;
        width: auto !important;
        border-radius: 7px !important;
      }
      .st-key-top_right_logout_btn button:hover {
        background: #15803d !important;
        border-color: #4ade80 !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      [data-testid="stHorizontalBlock"]:has(.logout-slot) {
        align-items: flex-start !important;
      }
      [data-testid="stHorizontalBlock"]:has(.logout-slot) > div:last-child {
        display: flex !important;
        justify-content: flex-end !important;
        padding-right: 0 !important;
      }
      [data-testid="stHorizontalBlock"]:has(.logout-slot) {
        gap: 14px !important;
        column-gap: 14px !important;
        align-items: flex-start !important;
      }
      [data-testid="stHorizontalBlock"]:has(.logout-slot) > div:last-child {
        display: flex !important;
        justify-content: flex-end !important;
        padding-right: 0 !important;
      }
      .logout-slot {
        display: flex;
        justify-content: flex-end;
        width: 100%;
        margin-right: 0 !important;
        padding-left: 6px;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      [data-testid="stHorizontalBlock"]:has(.logout-slot) {
        gap: 16px !important;
        column-gap: 16px !important;
        align-items: flex-start !important;
      }
      [data-testid="stHorizontalBlock"]:has(.logout-slot) > div:last-child {
        display: flex !important;
        justify-content: flex-end !important;
        padding-right: 0 !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      .st-key-top_right_logout_btn {
        display: flex !important;
        justify-content: flex-end !important;
        width: 100% !important;
      }
      .st-key-top_right_logout_btn button {
        transform: translateX(36px) !important;
      }
      .logout-slot {
        overflow: visible !important;
        margin-right: 0 !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      .panel:has(.cov-grid) {
        width: 100% !important;
      }
      .cov-grid {
        display: grid !important;
        grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)) !important;
        gap: 10px !important;
        width: 100% !important;
        padding-top: 6px !important;
      }
      .cov-grid .ent-row {
        display: flex !important;
        align-items: center !important;
        justify-content: space-between !important;
        gap: 10px !important;
        width: 100% !important;
        min-width: 0 !important;
        padding: 12px 14px !important;
        margin: 0 !important;
        border: 1px solid #1e293b !important;
        border-bottom: 1px solid #1e293b !important;
        border-radius: 8px !important;
        background: #0b1324 !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


st.markdown(
    """
    <style>
      [data-testid="stHorizontalBlock"]:has(.cov-grid) {
        display: block !important;
        width: 100% !important;
      }
      [data-testid="stHorizontalBlock"]:has(.cov-grid) > div {
        width: 100% !important;
        flex: 1 1 100% !important;
        max-width: 100% !important;
        margin-left: 0 !important;
        padding-left: 0 !important;
      }
      .element-container:has(.cov-grid),
      [data-testid="stMarkdownContainer"]:has(.cov-grid),
      .panel:has(.cov-grid) {
        width: 100% !important;
        max-width: 100% !important;
        margin-left: 0 !important;
      }
      .cov-grid {
        display: grid !important;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)) !important;
        gap: 10px !important;
        width: 100% !important;
      }
    </style>
    """,
    unsafe_allow_html=True,
)
