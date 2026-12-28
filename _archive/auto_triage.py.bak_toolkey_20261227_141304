import hashlib
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/devsecops-ai")
from graph import models, pipeline  # noqa: E402

DB_PATH = Path(os.getenv("DFOS_DB_PATH", "/opt/jenkins-sqlite/dbs/dfos-security.db"))
MODEL = os.getenv("OLLAMA_MODEL", "")
MAX_FINDINGS_PER_BUILD = int(os.getenv("AI_MAX_FINDINGS", "25"))


def pick_model() -> str:
    if MODEL:
        return MODEL
    try:
        avail = models() or []
    except Exception:
        avail = []
    for pref in ("qwen", "llama", "gemma", "deepseek", "mistral"):
        for m in avail:
            if str(m).startswith(pref):
                return m
    return avail[0] if avail else "gemma3:4b"


def sig(row: dict) -> str:
    raw = "|".join(
        str(row.get(k) or "")
        for k in ("tool", "severity", "file_path", "line", "cve", "title")
    )
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:24]


def build_solution(row: dict) -> tuple[str, str, str, str]:
    title = (row.get("title") or "").strip()
    desc = (row.get("description") or "").strip()
    rem = (row.get("remediation") or "").strip()
    hay = f"{title} {desc} {rem}".lower()

    root_cause = title[:240] or "Static/SCA finding detected in build."
    if "255" in rem or "tainted file" in hay or "phpexcel" in hay:
        fix_summary = "Whitelist/canonicalize file paths with realpath/basename; plan PHPExcel to PhpSpreadsheet migration."
        code_patch = "$real = realpath($baseDir . '/' . basename($input)); if (!$real || strpos($real, $baseDir) !== 0) { throw new RuntimeException('Invalid path'); }"
        verify_step = "Re-run Psalm & Semgrep on affected file and verify upload/export flows."
    elif "371" in rem or "tainted url" in hay or "ssrf" in hay:
        fix_summary = "Validate outbound URLs with filter_var and allow only http/https + non-private IPs."
        code_patch = "if (!filter_var($url, FILTER_VALIDATE_URL)) { throw new InvalidArgumentException('Bad URL'); }"
        verify_step = "Re-run Psalm & ZAP/Nuclei SSRF checks."
    elif "254" in rem or "sql" in hay:
        fix_summary = "Replace string concatenation with parameterized/prepared queries."
        code_patch = "$stmt = $db->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]);"
        verify_step = "Re-run Psalm/Semgrep SQLi rules and regression tests."
    elif "256" in rem or "header" in hay:
        fix_summary = "Strip CR/LF characters before setting headers or mail fields."
        code_patch = "$clean = str_replace([\"\\r\", \"\\n\"], '', (string)$val);"
        verify_step = "Re-run Psalm header injection check."
    else:
        fix_summary = rem if rem and rem != "None" else "Validate and sanitize untrusted input before sink; upgrade vulnerable dependency."
        code_patch = desc[:400] if desc else "Apply upstream patch / strict allowlist validation."
        verify_step = "Re-run Jenkins security stage and confirm finding count drops."

    return root_cause, fix_summary[:500], code_patch[:800], verify_step[:300]


def main() -> None:
    if not DB_PATH.exists():
        raise SystemExit(f"DB not found: {DB_PATH}")

    model_name = pick_model()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    with closing(sqlite3.connect(str(DB_PATH), timeout=60)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_ai_solutions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                build_id INTEGER NOT NULL,
                finding_sig TEXT NOT NULL,
                tool TEXT, severity TEXT, file_path TEXT, line_no INTEGER, cve TEXT,
                model_used TEXT, root_cause TEXT, fix_summary TEXT, code_patch TEXT, verify_step TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(build_id, finding_sig)
            )
            """
        )
        b_cols = {r[1] for r in conn.execute("PRAGMA table_info(builds)").fetchall()}
        if "ai_triaged_at" not in b_cols:
            conn.execute("ALTER TABLE builds ADD COLUMN ai_triaged_at TEXT")
        conn.commit()

        pending = conn.execute(
            """
            SELECT id, build_name, build_number
            FROM builds
            WHERE ai_triaged_at IS NULL OR analysis_json IS NULL OR analysis_json = ''
            ORDER BY id ASC
            """
        ).fetchall()

        f_cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
        has_tools = bool(
            conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()
        )
        join_tools = "LEFT JOIN tools t ON t.id = f.tool_id" if ("tool_id" in f_cols and has_tools) else ""
        tool_expr = (
            "COALESCE(t.name, CAST(f.tool_id AS TEXT))"
            if ("tool_id" in f_cols and has_tools)
            else ("CAST(f.tool_id AS TEXT)" if "tool_id" in f_cols else "'unknown'")
        )
        epss_expr = "COALESCE(f.epss, 0)" if "epss" in f_cols else "0"
        kev_expr = "COALESCE(f.kev, 0)" if "kev" in f_cols else "0"

        for b in pending:
            bid = b["id"]
            job = b["build_name"]
            bno = int(b["build_number"])

            try:
                pipeline.invoke({
                    "db_path": str(DB_PATH),
                    "job_name": job,
                    "build_number": bno,
                    "model": model_name,
                })
            except Exception as exc:
                print(f"[WARN] pipeline failed for {job} #{bno}: {exc}")

            f_rows = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT {tool_expr} AS tool, f.severity, f.title, f.file_path, f.line,
                           f.cve, {epss_expr} AS epss, {kev_expr} AS kev, f.cwe,
                           f.description, f.remediation
                    FROM findings f
                    {join_tools}
                    WHERE f.build_id = ?
                    ORDER BY {kev_expr} DESC, {epss_expr} DESC,
                             CASE f.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
                             f.id ASC
                    LIMIT ?
                    """,
                    (bid, MAX_FINDINGS_PER_BUILD),
                ).fetchall()
            ]

            for r in f_rows:
                f_sig = sig(r)
                root_cause, fix_summary, code_patch, verify_step = build_solution(r)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO finding_ai_solutions
                        (build_id, finding_sig, tool, severity, file_path, line_no, cve,
                         model_used, root_cause, fix_summary, code_patch, verify_step, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        bid, f_sig, r.get("tool"), r.get("severity"),
                        r.get("file_path"), r.get("line"), r.get("cve"),
                        model_name, root_cause, fix_summary, code_patch, verify_step, now_iso,
                    ),
                )

            conn.execute("UPDATE builds SET ai_triaged_at=? WHERE id=?", (now_iso, bid))
            conn.commit()
            print(f"[OK] Auto-triaged {job} #{bno} ({len(f_rows)} priority findings)")

    os.chmod(DB_PATH, 0o664)


if __name__ == "__main__":
    main()
