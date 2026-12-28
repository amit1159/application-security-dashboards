import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sbom_components (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            build_id INTEGER NOT NULL,
            tool_key TEXT NOT NULL,
            name TEXT NOT NULL,
            version TEXT DEFAULT '',
            comp_type TEXT DEFAULT 'library',
            scope TEXT DEFAULT 'not-specified',
            purl TEXT DEFAULT '',
            licenses TEXT DEFAULT '',
            source_file TEXT DEFAULT '',
            is_direct_req INTEGER NOT NULL DEFAULT 0,
            req_constraint TEXT DEFAULT '',
            UNIQUE(build_id, tool_key, name, version, purl)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sbom_build ON sbom_components(build_id, tool_key)"
    )
    conn.commit()


def load_composer_reqs(composer_path: Path) -> dict[str, tuple[int, str]]:
    reqs: dict[str, tuple[int, str]] = {}
    if not composer_path.exists():
        return reqs
    data = json.loads(composer_path.read_text(encoding="utf-8"))
    for k, v in (data.get("require") or {}).items():
        reqs[k.lower()] = (1, f"require: {v}")
    for k, v in (data.get("require-dev") or {}).items():
        reqs.setdefault(k.lower(), (1, f"require-dev: {v}"))
    return reqs


def extract_licenses(comp: dict) -> str:
    out = []
    for entry in comp.get("licenses") or []:
        lic = entry.get("license") or {}
        val = lic.get("id") or lic.get("name")
        if val and val not in out:
            out.append(val)
    return ", ".join(out)


def import_cdx(
    conn: sqlite3.Connection,
    build_id: int,
    tool_key: str,
    cdx_path: Path,
    reqs: dict[str, tuple[int, str]],
) -> int:
    data = json.loads(cdx_path.read_text(encoding="utf-8"))
    count = 0
    for comp in data.get("components") or []:
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        version = str(comp.get("version") or "").strip()
        comp_type = str(comp.get("type") or "unknown").strip()
        scope = str(comp.get("scope") or "not-specified").strip()
        purl = str(comp.get("purl") or "").strip()
        licenses = extract_licenses(comp)
        is_direct, req_constraint = reqs.get(name.lower(), (0, ""))

        conn.execute(
            """
            INSERT INTO sbom_components (
                build_id, tool_key, name, version, comp_type, scope,
                purl, licenses, source_file, is_direct_req, req_constraint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(build_id, tool_key, name, version, purl) DO UPDATE SET
                comp_type = excluded.comp_type,
                scope = excluded.scope,
                licenses = excluded.licenses,
                source_file = excluded.source_file,
                is_direct_req = CASE
                    WHEN excluded.is_direct_req = 1 THEN 1
                    ELSE sbom_components.is_direct_req
                END,
                req_constraint = CASE
                    WHEN excluded.req_constraint != '' THEN excluded.req_constraint
                    ELSE sbom_components.req_constraint
                END
            """,
            (
                build_id,
                tool_key,
                name,
                version,
                comp_type,
                scope,
                purl,
                licenses,
                str(cdx_path),
                is_direct,
                req_constraint,
            ),
        )
        count += 1
    return count


def main() -> None:
    if len(sys.argv) < 5:
        print("Usage: import_sbom.py <db_path> <build_name> <build_number> <report_dir> [composer_json]")
        sys.exit(1)

    db_path = sys.argv[1]
    build_name = sys.argv[2]
    build_number = int(sys.argv[3])
    report_dir = Path(sys.argv[4])
    composer_path = Path(sys.argv[5]) if len(sys.argv) > 5 else Path("/var/www/html/master/composer.json")

    reqs = load_composer_reqs(composer_path)

    with closing(sqlite3.connect(db_path, timeout=30)) as conn:
        ensure_schema(conn)
        row = conn.execute(
            "SELECT id FROM builds WHERE build_name=? AND build_number=?",
            (build_name, build_number),
        ).fetchone()
        if not row:
            raise SystemExit(f"Build not found: {build_name} #{build_number}")
        build_id = int(row[0])

        sources = [
            ("syft-sbom", report_dir / "syft-sbom.cdx.json"),
            ("trivy-sbom", report_dir / "trivy-sbom.cdx.json"),
        ]
        total = 0
        for tool_key, path in sources:
            if path.exists():
                n = import_cdx(conn, build_id, tool_key, path, reqs)
                print(f"[OK] {tool_key}: {n} components from {path}")
                total += n
        conn.commit()
        print(f"[DONE] Total processed for {build_name} #{build_number}: {total}")


if __name__ == "__main__":
    main()
