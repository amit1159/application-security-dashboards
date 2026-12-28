#!/usr/bin/env python3
"""Ingest Jenkins security JSON/SARIF reports into ONE shared SQLite DB using shared parsers.py."""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

PARSERS_DIR = os.environ.get("DEVSECOPS_PARSERS_DIR", "/opt/devsecops-ai")
if PARSERS_DIR not in sys.path:
    sys.path.insert(0, PARSERS_DIR)

from parsers import PARSERS, parse as shared_parse  # noqa: E402

DB_DIR = Path(os.environ.get("SQLITE_DB_DIR", "/opt/jenkins-sqlite/dbs")).resolve()
DEFAULT_DB_NAME = os.environ.get("SQLITE_DB_NAME", "dfos-security.db")

IGNORE_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "system", "storage"}
IGNORE_FILES = {
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "tsconfig.json", "jsconfig.json", "manifest.json", "settings.json",
    "ai-request.json", "ai-response.json",
}
REPORT_DIRS = {"report", "reports", "security", "security-reports", "scan", "scans", "artifacts"}
NAME_HINTS = (
    "semgrep", "gitleaks", "trivy", "syft", "sbom", "zap", "owasp", "psalm",
    "sonar", "nuclei", "katana", "pynt", "retire", "subfinder", "grype",
    "report", "scan", "audit", "vuln", "finding", "sarif", "vex", "epss", "kev",
)
SEV_MAP = {
    "critical": "Critical", "blocker": "Critical", "fatal": "Critical",
    "high": "High", "error": "High", "major": "High", "3": "High",
    "medium": "Medium", "moderate": "Medium", "warning": "Medium", "warn": "Medium", "2": "Medium",
    "low": "Low", "minor": "Low", "note": "Low", "1": "Low",
    "info": "Info", "informational": "Info", "none": "Info", "0": "Info",
}
SECRET_KEYS = {"secret", "match", "raw_secret", "token", "password", "api_key", "lines", "code", "evidence", "attack"}

TOOL_ALIASES = {
    "gitleaks-report": "gitleaks",
    "semgrep": "semgrep",
    "trivy-report": "trivy",
    "trivy-sbom-vulnerabilities": "trivy-sbom",
    "syft-sbom-vulnerabilities": "syft-sbom",
    "trivy-sbom.cdx": "trivy-sbom-cdx",
    "syft-sbom.cdx": "syft-sbom-cdx",
    "zap-dast-report": "zap",
    "psalm": "psalm",
    "retire": "retire",
    "epss-kev-report": "epss-kev",
}

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS builds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_number INTEGER NOT NULL,
    build_name TEXT NOT NULL,
    branch TEXT NOT NULL,
    status TEXT NOT NULL,
    commit_sha TEXT,
    scan_time TEXT NOT NULL,
    UNIQUE(build_name, build_number)
);
CREATE TABLE IF NOT EXISTS tools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_key TEXT NOT NULL UNIQUE,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    tool_id INTEGER NOT NULL,
    source_file TEXT NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT,
    ran_at TEXT NOT NULL,
    UNIQUE(build_id, tool_id, source_file),
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (tool_id) REFERENCES tools(id)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    tool_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    title TEXT,
    location TEXT,
    description TEXT,
    file_path TEXT,
    line INTEGER,
    cwe TEXT,
    cve TEXT,
    cvss REAL,
    epss REAL,
    kev INTEGER DEFAULT 0,
    remediation TEXT,
    UNIQUE(build_id, tool_id, fingerprint),
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (tool_id) REFERENCES tools(id)
);
CREATE INDEX IF NOT EXISTS idx_builds_name_num ON builds(build_name, build_number DESC);
CREATE INDEX IF NOT EXISTS idx_findings_build_sev ON findings(build_id, severity);
"""

EXTRA_FINDING_COLS = {
    "description": "TEXT",
    "file_path": "TEXT",
    "line": "INTEGER",
    "cwe": "TEXT",
    "cve": "TEXT",
    "cvss": "REAL",
    "epss": "REAL",
    "kev": "INTEGER DEFAULT 0",
    "remediation": "TEXT",
}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def slugify(text, limit=80):
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", unquote(text).strip()).strip("._-").lower()
    return (s or "default")[:limit]


def tool_key_from_file(name):
    stem = re.sub(r"(\.sarif)?\.(json|jsonl|sarif)$", "", name, flags=re.I)
    low = stem.lower()
    if low in TOOL_ALIASES:
        return TOOL_ALIASES[low]
    low = re.sub(r"[-_.]?(report|results?|output|scan|latest)$", "", low)
    return slugify(low, 50)


def resolve_single_db_path(db_name):
    DB_DIR.mkdir(parents=True, exist_ok=True)
    safe = Path(db_name).name
    if not safe.endswith(".db"):
        safe += ".db"
    p = (DB_DIR / safe).resolve()
    if DB_DIR not in p.parents:
        raise ValueError("Invalid DB path")
    return p


def ensure_schema(conn):
    conn.executescript(SCHEMA)
    ddl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='builds'").fetchone()
    if ddl_row and ddl_row[0] and "UNIQUE(build_name, build_number)" not in ddl_row[0]:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.executescript("""
            CREATE TABLE builds_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                build_number INTEGER NOT NULL,
                build_name TEXT NOT NULL,
                branch TEXT NOT NULL,
                status TEXT NOT NULL,
                commit_sha TEXT,
                scan_time TEXT NOT NULL,
                UNIQUE(build_name, build_number)
            );
            INSERT INTO builds_new (id, build_number, build_name, branch, status, commit_sha, scan_time)
            SELECT id, build_number, build_name, branch, status, commit_sha, scan_time FROM builds;
            DROP TABLE builds;
            ALTER TABLE builds_new RENAME TO builds;
            CREATE INDEX IF NOT EXISTS idx_builds_name_num ON builds(build_name, build_number DESC);
        """)
        conn.execute("PRAGMA foreign_keys = ON")

    existing = {row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
    for col, col_type in EXTRA_FINDING_COLS.items():
        if col not in existing:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {col_type}")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if k.lower() in SECRET_KEYS else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def norm_sev(val):
    return SEV_MAP.get(str(val or "").strip().lower(), "Medium")


def load_json_safe(path):
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        rows = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                return None
        return rows or None


def generic_extract(data, filename):
    out = []
    if isinstance(data, dict):
        if "template-id" in data and "info" in data:
            data = [data]
        else:
            for k in ("findings", "results", "vulnerabilities", "issues", "alerts", "data"):
                if isinstance(data.get(k), list):
                    data = data[k]
                    break
    if isinstance(data, list):
        tkey = tool_key_from_file(filename)
        for i, x in enumerate(data):
            if not isinstance(x, dict):
                continue
            if "template-id" in x and "info" in x:
                info = x.get("info") or {}
                rid = str(x.get("template-id") or f"{tkey}-{i+1}")
                loc = str(x.get("matched-at") or x.get("host") or "")
                out.append({
                    "fingerprint": hashlib.sha256(f"{tkey}|{rid}|{loc}".encode()).hexdigest()[:24],
                    "rule_id": rid[:200],
                    "severity": norm_sev(info.get("severity")),
                    "title": str(info.get("name") or rid)[:500],
                    "location": loc[:500],
                    "description": info.get("description"),
                    "file_path": loc[:500] or None,
                    "line": None,
                    "cwe": None,
                    "cve": None,
                    "cvss": None,
                    "remediation": info.get("remediation"),
                })
            else:
                rid = str(x.get("external_id") or x.get("cve") or x.get("id") or x.get("rule_id") or x.get("rule") or f"{tkey}-{i+1}")
                loc = str(x.get("location") or x.get("file") or x.get("path") or x.get("url") or "")
                out.append({
                    "fingerprint": hashlib.sha256(f"{tkey}|{rid}|{loc}".encode()).hexdigest()[:24],
                    "rule_id": rid[:200],
                    "severity": norm_sev(x.get("severity") or x.get("risk") or x.get("level")),
                    "title": str(x.get("title") or x.get("message") or x.get("description") or x.get("name") or rid)[:500],
                    "location": loc[:500],
                    "description": x.get("description") or x.get("message"),
                    "file_path": loc[:500] or None,
                    "line": None,
                    "cwe": x.get("cwe"),
                    "cve": x.get("cve") if str(x.get("cve") or "").startswith("CVE-") else None,
                    "cvss": None,
                    "remediation": x.get("remediation"),
                })
    return out


def format_location(file_path, line):
    fp_str = str(file_path or "").strip()
    if fp_str and line is not None and str(line).strip() not in ("", "0", "None"):
        return f"{fp_str}:{line}"[:500]
    return fp_str[:500]


def write_with_retry(db_path, writer_fn, retries=6):
    for attempt in range(retries):
        try:
            with closing(sqlite3.connect(db_path, timeout=30.0)) as c:
                c.execute("PRAGMA busy_timeout = 30000")
                c.execute("PRAGMA journal_mode = DELETE")
                c.execute("PRAGMA foreign_keys = ON")
                ensure_schema(c)
                c.execute("BEGIN IMMEDIATE")
                result = writer_fn(c)
                c.commit()
                return result
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower() and attempt < retries - 1:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--workspace", required=True)
    p.add_argument("--build-name", required=True, help="Jenkins job name (stored in builds.build_name)")
    p.add_argument("--branch", default="main")
    p.add_argument("--build-number", type=int, required=True)
    p.add_argument("--status", default="SUCCESS")
    p.add_argument("--commit", default="")
    p.add_argument("--since-epoch", type=float, default=None)
    p.add_argument("--db-name", default=DEFAULT_DB_NAME, help="Single shared SQLite DB filename")
    args = p.parse_args()

    ws = Path(args.workspace).resolve()
    if not ws.is_dir():
        raise SystemExit(f"Workspace not found: {ws}")

    files = []
    for root, dirs, names in os.walk(ws):
        dirs[:] = [d for d in dirs if d.lower() not in IGNORE_DIRS]
        rel_parts = {x.lower() for x in Path(root).relative_to(ws).parts}
        in_report_dir = bool(rel_parts & REPORT_DIRS)
        for n in sorted(names):
            fp = Path(root) / n
            if fp.suffix.lower() not in {".json", ".sarif", ".jsonl"} or n.lower() in IGNORE_FILES:
                continue
            if args.since_epoch is not None and fp.stat().st_mtime < args.since_epoch:
                continue
            if in_report_dir or any(h in n.lower() for h in NAME_HINTS):
                files.append(fp)

    epss_scores = {}
    for fp in files:
        if fp.name.lower() == "epss-kev-report.json":
            data = load_json_safe(fp)
            if isinstance(data, dict):
                for row in data.get("findings") or []:
                    cve = str(row.get("CVE") or "").upper()
                    if cve:
                        epss_scores[cve] = {
                            "epss": row.get("EPSS_Score"),
                            "kev": 1 if row.get("CISA_KEV") else 0,
                        }

    prepared = []
    for fp in files:
        raw_bytes = fp.read_bytes()
        if not raw_bytes.strip():
            continue
        tkey = tool_key_from_file(fp.name)
        parsed_rows = []
        safe_raw = None

        if tkey == "epss-kev" or fp.name.lower().endswith(".cdx.json"):
            data = load_json_safe(fp)
            if data is None:
                continue
            safe_raw = json.dumps(redact(data), separators=(",", ":"))
        elif tkey in PARSERS:
            try:
                found, safe_bytes = shared_parse(tkey, raw_bytes)
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                print(f"[WARN] Parser failed for {fp.name} ({tkey}): {exc}", file=sys.stderr)
                continue
            safe_raw = safe_bytes.decode("utf-8", errors="replace")
            for fprint, item in found.items():
                title = str(item.get("title") or tkey)[:500]
                cve = str(item.get("cve") or "").upper() or None
                enr = epss_scores.get(cve) or {}
                rule_id = cve or title[:200]
                file_path = item.get("file_path")
                line = item.get("line")
                parsed_rows.append({
                    "fingerprint": fprint[:24],
                    "rule_id": rule_id,
                    "severity": norm_sev(item.get("severity")),
                    "title": title,
                    "location": format_location(file_path, line),
                    "description": item.get("description"),
                    "file_path": str(file_path)[:500] if file_path else None,
                    "line": int(line) if isinstance(line, int) else None,
                    "cwe": str(item.get("cwe"))[:50] if item.get("cwe") else None,
                    "cve": cve,
                    "cvss": float(item["cvss"]) if isinstance(item.get("cvss"), (int, float)) else None,
                    "epss": float(enr["epss"]) if isinstance(enr.get("epss"), (int, float)) else None,
                    "kev": int(enr.get("kev") or 0),
                    "remediation": item.get("remediation"),
                })
        else:
            data = load_json_safe(fp)
            if data is None:
                continue
            if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
                parsed_rows = []
            else:
                parsed_rows = generic_extract(data, fp.name)
                for row in parsed_rows:
                    cve = str(row.get("cve") or "").upper() or None
                    enr = epss_scores.get(cve) or {}
                    row["epss"] = float(enr["epss"]) if isinstance(enr.get("epss"), (int, float)) else None
                    row["kev"] = int(enr.get("kev") or 0)
            safe_raw = json.dumps(redact(data), separators=(",", ":"))

        if tkey == "psalm":
            parsed_rows = [
                r for r in parsed_rows
                if str(r["rule_id"]).startswith("Tainted") or str(r["title"]).startswith("Tainted")
            ]

        if safe_raw and len(safe_raw) > 2_000_000:
            safe_raw = None
        prepared.append((tkey, fp.name, parsed_rows, safe_raw))

    db_path = resolve_single_db_path(args.db_name)
    ts = now_iso()

    def do_write(c):
        c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('mode', 'single_db')")
        c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('updated_at', ?)", (ts,))
        c.execute(
            """INSERT INTO builds (build_number, build_name, branch, status, commit_sha, scan_time)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(build_name, build_number) DO UPDATE SET
                 branch=excluded.branch, status=excluded.status,
                 commit_sha=excluded.commit_sha, scan_time=excluded.scan_time""",
            (args.build_number, args.build_name, args.branch, args.status, args.commit, ts),
        )
        build_id = c.execute(
            "SELECT id FROM builds WHERE build_name=? AND build_number=?",
            (args.build_name, args.build_number),
        ).fetchone()[0]
        c.execute("DELETE FROM findings WHERE build_id=?", (build_id,))
        c.execute("DELETE FROM tool_runs WHERE build_id=?", (build_id,))

        total_saved = 0
        for tkey, source_file, parsed_rows, safe_raw in prepared:
            c.execute(
                """INSERT INTO tools (tool_key, first_seen, last_seen) VALUES (?, ?, ?)
                   ON CONFLICT(tool_key) DO UPDATE SET last_seen=excluded.last_seen""",
                (tkey, ts, ts),
            )
            tid = c.execute("SELECT id FROM tools WHERE tool_key=?", (tkey,)).fetchone()[0]
            c.execute(
                """INSERT INTO tool_runs (build_id, tool_id, source_file, findings_count, raw_json, ran_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (build_id, tid, source_file, len(parsed_rows), safe_raw, ts),
            )
            for row in parsed_rows:
                cur = c.execute(
                    """INSERT OR IGNORE INTO findings (
                         build_id, tool_id, fingerprint, rule_id, severity, status, title, location,
                         description, file_path, line, cwe, cve, cvss, epss, kev, remediation
                       ) VALUES (?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        build_id, tid, row["fingerprint"], row["rule_id"], row["severity"],
                        row["title"], row["location"], row["description"], row["file_path"],
                        row["line"], row["cwe"], row["cve"], row["cvss"], row["epss"],
                        row["kev"], row["remediation"],
                    ),
                )
                total_saved += cur.rowcount
        return total_saved

    total_saved = write_with_retry(db_path, do_write)
    os.chmod(db_path, 0o640)
    print(f"[OK] {db_path} | Job={args.build_name} | Build #{args.build_number} | {len(prepared)} file(s) | {total_saved} finding(s) saved")


if __name__ == "__main__":
    main()
