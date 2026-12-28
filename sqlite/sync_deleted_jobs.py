#!/usr/bin/env python3
import os
import sqlite3
import sys
from pathlib import Path

DB_PATH = Path(os.getenv("SQLITE_DB_PATH", "/opt/jenkins-sqlite/dbs/dfos-security.db"))
JENKINS_JOBS_DIR = Path(os.getenv("JENKINS_JOBS_DIR", "/var/lib/jenkins/jobs"))
DRY_RUN = "--dry-run" in sys.argv


def main():
    if not DB_PATH.is_file():
        print(f"DB not found: {DB_PATH}")
        return 1
    if not JENKINS_JOBS_DIR.is_dir():
        print(f"Jenkins jobs dir not found: {JENKINS_JOBS_DIR}")
        return 1

    # Active jobs currently present in Jenkins
    active_jobs = {p.name for p in JENKINS_JOBS_DIR.iterdir() if p.is_dir()}
    if not active_jobs:
        print("Safety stop: no jobs found in Jenkins dir, skipping delete.")
        return 0

    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    try:
        db_jobs = {
            r[0]
            for r in conn.execute("SELECT DISTINCT build_name FROM builds WHERE build_name IS NOT NULL")
        }
        deleted_jobs = sorted(db_jobs - active_jobs)

        if not deleted_jobs:
            print("No deleted Jenkins jobs found in DB.")
            return 0

        for job in deleted_jobs:
            build_ids = [
                r[0] for r in conn.execute("SELECT id FROM builds WHERE build_name = ?", (job,))
            ]
            if DRY_RUN:
                print(f"[DRY-RUN] Would delete job '{job}' ({len(build_ids)} builds)")
                continue

            placeholders = ",".join("?" for _ in build_ids)
            conn.execute(f"DELETE FROM findings WHERE build_id IN ({placeholders})", build_ids)
            conn.execute(f"DELETE FROM tool_runs WHERE build_id IN ({placeholders})", build_ids)
            conn.execute("DELETE FROM builds WHERE build_name = ?", (job,))
            print(f"Deleted job '{job}' ({len(build_ids)} builds + related tool_runs/findings)")

        if not DRY_RUN:
            conn.commit()
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
