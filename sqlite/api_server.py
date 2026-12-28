#!/usr/bin/env python3
"""Read-only JSON API for /opt/jenkins-sqlite/dbs/*.db (Python stdlib only)."""

import json
import os
import sqlite3
import sys
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DB_DIR = Path(os.environ.get("SQLITE_DB_DIR", "/opt/jenkins-sqlite/dbs")).resolve()
HOST = os.environ.get("API_HOST", "127.0.0.1")
PORT = int(os.environ.get("API_PORT", "8200"))


def list_db_files() -> dict[str, Path]:
    if not DB_DIR.is_dir():
        return {}
    mapping = {}
    for p in sorted(DB_DIR.glob("*.db")):
        rp = p.resolve()
        if rp.is_file() and DB_DIR in rp.parents:
            mapping[rp.stem] = rp
    return mapping


def open_ro(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def get_meta(conn: sqlite3.Connection) -> dict:
    try:
        return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta").fetchall()}
    except sqlite3.Error:
        return {}


def resolve_build(conn: sqlite3.Connection, build_param: str | None):
    if build_param and build_param.isdigit():
        return conn.execute(
            "SELECT * FROM builds WHERE build_number = ?", (int(build_param),)
        ).fetchone()
    return conn.execute(
        "SELECT * FROM builds ORDER BY build_number DESC LIMIT 1"
    ).fetchone()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def require_db(self, qs: dict):
        dbs = list_db_files()
        if not dbs:
            self.send_json(404, {"error": "No SQLite databases found"})
            return None, None
        requested = (qs.get("db") or [""])[0].strip()
        if not requested:
            key = max(dbs, key=lambda k: dbs[k].stat().st_mtime)
            return key, dbs[key]
        if requested not in dbs:
            self.send_json(404, {"error": "Unknown database"})
            return None, None
        return requested, dbs[requested]

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        route = path[4:] if path.startswith("/api/") else path

        try:
            if route == "/health":
                return self.send_json(200, {"status": "ok", "databases": len(list_db_files())})

            if route == "/databases":
                items = []
                for key, db_path in list_db_files().items():
                    try:
                        with closing(open_ro(db_path)) as c:
                            meta = get_meta(c)
                            latest = c.execute(
                                "SELECT build_number, branch, status, scan_time FROM builds ORDER BY build_number DESC LIMIT 1"
                            ).fetchone()
                            build_count = c.execute("SELECT COUNT(*) FROM builds").fetchone()[0]
                        items.append({
                            "db": key,
                            "build_name": meta.get("build_name", key),
                            "branch": meta.get("branch") or (latest["branch"] if latest else ""),
                            "latest_build": latest["build_number"] if latest else None,
                            "latest_status": latest["status"] if latest else None,
                            "latest_scan_time": latest["scan_time"] if latest else None,
                            "builds_count": build_count,
                        })
                    except sqlite3.Error:
                        continue
                items.sort(key=lambda x: x["latest_scan_time"] or "", reverse=True)
                return self.send_json(200, {"items": items})

            db_key, db_path = self.require_db(qs)
            if db_path is None:
                return

            if route == "/overview":
                build_param = (qs.get("build") or [None])[0]
                with closing(open_ro(db_path)) as c:
                    latest = resolve_build(c, build_param)
                    if not latest:
                        return self.send_json(200, {
                            "db": db_key, "build": None, "kpis": {}, "tools": [], "trends": [], "top_findings": []
                        })
                    bid = latest["id"]

                    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
                    for r in c.execute(
                        "SELECT severity, COUNT(*) AS cnt FROM findings WHERE build_id = ? GROUP BY severity",
                        (bid,),
                    ).fetchall():
                        sev[r["severity"]] = r["cnt"]

                    st_map = {"Open": 0, "Fixed": 0}
                    for r in c.execute(
                        "SELECT status, COUNT(*) AS cnt FROM findings WHERE build_id = ? GROUP BY status",
                        (bid,),
                    ).fetchall():
                        st_map[r["status"]] = r["cnt"]

                    kpis = {
                        "total": sum(sev.values()),
                        "critical": sev["Critical"],
                        "high": sev["High"],
                        "medium": sev["Medium"],
                        "low": sev["Low"],
                        "info": sev["Info"],
                        "open": st_map.get("Open", 0),
                        "fixed": st_map.get("Fixed", 0),
                    }

                    tools = [
                        dict(r) for r in c.execute(
                            """
                            SELECT t.tool_key, r.source_file, r.findings_count, r.ran_at
                            FROM tool_runs r JOIN tools t ON t.id = r.tool_id
                            WHERE r.build_id = ?
                            ORDER BY t.tool_key ASC
                            """,
                            (bid,),
                        ).fetchall()
                    ]

                    trends = [
                        dict(r) for r in c.execute(
                            """
                            SELECT
                                b.build_number, b.scan_time,
                                COUNT(f.id) AS total,
                                COALESCE(SUM(CASE WHEN f.severity = 'Critical' THEN 1 ELSE 0 END), 0) AS critical,
                                COALESCE(SUM(CASE WHEN f.severity = 'High' THEN 1 ELSE 0 END), 0) AS high,
                                COALESCE(SUM(CASE WHEN f.severity = 'Medium' THEN 1 ELSE 0 END), 0) AS medium
                            FROM builds b
                            LEFT JOIN findings f ON f.build_id = b.id
                            GROUP BY b.id
                            ORDER BY b.build_number DESC
                            LIMIT 15
                            """
                        ).fetchall()
                    ][::-1]

                    top_findings = [
                        dict(r) for r in c.execute(
                            """
                            SELECT t.tool_key, f.rule_id, f.severity, f.title, f.location, f.status
                            FROM findings f JOIN tools t ON t.id = f.tool_id
                            WHERE f.build_id = ?
                            ORDER BY
                                CASE f.severity
                                    WHEN 'Critical' THEN 1 WHEN 'High' THEN 2
                                    WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
                                END, f.id DESC
                            LIMIT 10
                            """,
                            (bid,),
                        ).fetchall()
                    ]

                    return self.send_json(200, {
                        "db": db_key,
                        "build": dict(latest),
                        "kpis": kpis,
                        "tools": tools,
                        "trends": trends,
                        "top_findings": top_findings,
                    })

            if route == "/builds":
                limit_raw = (qs.get("limit") or ["30"])[0]
                limit = max(1, min(int(limit_raw) if limit_raw.isdigit() else 30, 200))
                with closing(open_ro(db_path)) as c:
                    rows = [
                        dict(r) for r in c.execute(
                            """
                            SELECT b.build_number, b.build_name, b.branch, b.status,
                                   b.commit_sha, b.scan_time, COUNT(f.id) AS findings_count
                            FROM builds b
                            LEFT JOIN findings f ON f.build_id = b.id
                            GROUP BY b.id
                            ORDER BY b.build_number DESC
                            LIMIT ?
                            """,
                            (limit,),
                        ).fetchall()
                    ]
                return self.send_json(200, {"db": db_key, "items": rows})

            if route == "/findings":
                build_param = (qs.get("build") or [None])[0]
                sev = (qs.get("severity") or [""])[0].strip()
                tool = (qs.get("tool") or [""])[0].strip()
                status = (qs.get("status") or [""])[0].strip()
                search = (qs.get("search") or [""])[0].strip()
                limit_raw = (qs.get("limit") or ["200"])[0]
                offset_raw = (qs.get("offset") or ["0"])[0]
                limit = max(1, min(int(limit_raw) if limit_raw.isdigit() else 200, 1000))
                offset = max(0, int(offset_raw) if offset_raw.isdigit() else 0)

                with closing(open_ro(db_path)) as c:
                    b = resolve_build(c, build_param)
                    if not b:
                        return self.send_json(200, {"db": db_key, "total": 0, "items": []})
                    clauses, params = ["f.build_id = ?"], [b["id"]]
                    if sev:
                        clauses.append("f.severity = ?")
                        params.append(sev)
                    if tool:
                        clauses.append("t.tool_key = ?")
                        params.append(tool)
                    if status:
                        clauses.append("f.status = ?")
                        params.append(status)
                    if search:
                        like = f"%{search}%"
                        clauses.append("(f.rule_id LIKE ? OR COALESCE(f.title,'') LIKE ? OR COALESCE(f.location,'') LIKE ?)")
                        params.extend([like, like, like])
                    where = " AND ".join(clauses)
                    total = c.execute(
                        f"SELECT COUNT(*) FROM findings f JOIN tools t ON t.id = f.tool_id WHERE {where}",
                        params,
                    ).fetchone()[0]
                    rows = [
                        dict(r) for r in c.execute(
                            f"""
                            SELECT t.tool_key, f.rule_id, f.severity, f.status, f.title, f.location
                            FROM findings f JOIN tools t ON t.id = f.tool_id
                            WHERE {where}
                            ORDER BY
                                CASE f.severity
                                    WHEN 'Critical' THEN 1 WHEN 'High' THEN 2
                                    WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5
                                END, f.id DESC
                            LIMIT ? OFFSET ?
                            """,
                            [*params, limit, offset],
                        ).fetchall()
                    ]
                return self.send_json(200, {
                    "db": db_key,
                    "build_number": b["build_number"],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "items": rows,
                })

            return self.send_json(404, {"error": "Endpoint not found"})
        except sqlite3.Error as exc:
            print(f"[DB ERROR] {exc}", file=sys.stderr, flush=True)
            return self.send_json(500, {"error": "Database query failed"})


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Serving read-only SQLite API on http://{HOST}:{PORT} (DB_DIR={DB_DIR})", flush=True)
    srv.serve_forever()
