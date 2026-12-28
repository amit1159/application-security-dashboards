import argparse
import json
import sqlite3
import time
import urllib.request


def ollama_check(ollama_url: str, model: str, item: dict, timeout: int = 180) -> str:
    prompt = (
        "No intro text. Output ONLY these 3 lines:\n"
        "Risk: <true-positive|likely-fp|vendor-noise|remove-or-exclude>\n"
        "Fix: <1 concrete action; if *backup* or assets/demo, say remove/exclude from webroot first>\n"
        "Verify: <1 concrete check>\n"
        "Rule: assets/zohoapi is app code, not vendor-noise.\n"
        f"Data: {json.dumps(item, ensure_ascii=False)}"
    )
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"num_predict": 120, "temperature": 0.1},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return (data.get("response") or "").strip()


def ensure_column(conn: sqlite3.Connection, table: str, col: str, col_type: str = "TEXT"):
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}")
        conn.commit()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-file", required=True)
    ap.add_argument("--db", default="/opt/jenkins-sqlite/dbs/dfos-security.db")
    ap.add_argument("--column", default="ai_triage_summary")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    raw = json.loads(open(args.json_file, "r", encoding="utf-8").read())
    items = raw if isinstance(raw, list) else raw.get("findings") or raw.get("results") or []

    conn = sqlite3.connect(args.db, timeout=30)
    ensure_column(conn, "findings", args.column, "TEXT")

    updated = 0
    for item in items:
        if updated >= args.limit:
            break
        fid = item.get("id") or item.get("finding_id")
        if not fid:
            continue
        fid = int(fid)
        existing = conn.execute(
            f"SELECT {args.column} FROM findings WHERE id = ?", (fid,)
        ).fetchone()
        if existing and existing[0] and str(existing[0]).strip():
            continue

        t0 = time.time()
        try:
            summary = ollama_check(args.ollama_url, args.model, item, timeout=args.timeout)
        except Exception as e:
            print(f"[{updated+1}/{args.limit}] id={fid} ERROR: {e}", flush=True)
            continue

        conn.execute(
            f"UPDATE findings SET {args.column} = ? WHERE id = ?",
            (summary, fid),
        )
        conn.commit()
        updated += 1
        print(f"[{updated}/{args.limit}] id={fid} saved in {time.time()-t0:.1f}s", flush=True)

    conn.close()
    print(f"Done. Updated {updated} rows in findings.{args.column}")


if __name__ == "__main__":
    main()
