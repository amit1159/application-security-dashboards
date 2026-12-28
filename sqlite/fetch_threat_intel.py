#!/usr/bin/env python3
"""Fetch latest exploit & vulnerability intelligence from 7 public sources into dfos-security.db."""
import csv
import io
import json
import os
import sqlite3
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_PATH = Path(os.environ.get("SQLITE_DB_PATH", "/opt/jenkins-sqlite/dbs/dfos-security.db")).resolve()
TIMEOUT = 20
HEADERS = {"User-Agent": "DFOS-DevSecOps-Intel/1.0"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    item_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT,
    cvss REAL,
    epss REAL,
    kev INTEGER DEFAULT 0,
    published_at TEXT,
    url TEXT,
    summary TEXT,
    fetched_at TEXT NOT NULL,
    UNIQUE(source, item_id)
);
CREATE INDEX IF NOT EXISTS idx_ti_source_pub ON threat_intel(source, published_at DESC);
"""


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def http_get_text(url, extra_headers=None):
    hdrs = dict(HEADERS)
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def http_post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={**HEADERS, "Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_cisa_kev(limit=30):
    raw = json.loads(http_get_text("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    vulns = sorted(raw.get("vulnerabilities", []), key=lambda v: v.get("dateAdded", ""), reverse=True)[:limit]
    return [
        {
            "source": "CISA KEV",
            "item_id": v.get("cveID", ""),
            "title": f"{v.get('vendorProject', '')} {v.get('product', '')} — {v.get('vulnerabilityName', '')}".strip(" —"),
            "severity": "Critical",
            "epss": None,
            "kev": 1,
            "published_at": v.get("dateAdded", ""),
            "url": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID', '')}",
            "summary": (v.get("shortDescription") or "")[:400],
        }
        for v in vulns if v.get("cveID")
    ]


def fetch_epss_for_cves(cves):
    if not cves:
        return []
    out = []
    # Batch in chunks of 50
    for i in range(0, min(len(cves), 150), 50):
        chunk = ",".join(cves[i:i + 50])
        data = json.loads(http_get_text(f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(chunk)}"))
        for row in data.get("data", []):
            score = float(row.get("epss", 0))
            pct = float(row.get("percentile", 0))
            out.append({
                "source": "FIRST.org EPSS",
                "item_id": row.get("cve", ""),
                "title": f"{row.get('cve', '')} — EPSS {score*100:.1f}% (Percentile {pct*100:.1f}%)",
                "severity": "Critical" if score >= 0.7 else "High" if score >= 0.3 else "Medium",
                "epss": score,
                "kev": 0,
                "published_at": row.get("date", ""),
                "url": f"https://nvd.nist.gov/vuln/detail/{row.get('cve', '')}",
                "summary": f"30-day exploitation probability: {score*100:.2f}% | Percentile: {pct*100:.1f}%",
            })
    return out


def fetch_nvd_recent(limit=20):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=7)
    url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0"
        f"?pubStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&pubEndDate={end.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&resultsPerPage={limit}"
    )
    data = json.loads(http_get_text(url))
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        descs = cve.get("descriptions") or []
        desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        metrics = cve.get("metrics") or {}
        cvss_list = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
        sev = (cvss_list[0].get("cvssData", {}).get("baseSeverity") if cvss_list else "UNKNOWN").capitalize()
        cvss_score = cvss_list[0].get("cvssData", {}).get("baseScore") if cvss_list else None
        out.append({
            "source": "NIST NVD",
            "item_id": cid,
            "title": f"{cid} ({sev})",
            "severity": sev if sev in ("Critical", "High", "Medium", "Low") else "Medium",
            "cvss": cvss_score,
            "epss": None,
            "kev": 0,
            "published_at": (cve.get("published") or "")[:10],
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "summary": desc[:400],
        })
    return out


def fetch_github_advisories(limit=20):
    out, seen = [], set()
    per_sev = max(5, limit // 2)
    for sev in ("critical", "high"):
        url = f"https://api.github.com/advisories?per_page={per_sev}&severity={sev}"
        rows = json.loads(http_get_text(url, {"Accept": "application/vnd.github+json"}))
        for a in rows:
            gid = a.get("ghsa_id") or a.get("cve_id") or ""
            if not gid or gid in seen:
                continue
            seen.add(gid)
            out.append({
                "source": "GitHub Advisories",
                "item_id": gid,
                "title": f"{a.get('cve_id') or gid}: {a.get('summary', '')}"[:220],
                "severity": str(a.get("severity") or sev).capitalize(),
                "epss": None,
                "kev": 0,
                "published_at": (a.get("published_at") or "")[:10],
                "url": a.get("html_url", ""),
                "summary": (a.get("description") or a.get("summary") or "")[:400],
            })
    return out[:limit]


def fetch_osv_sample():
    # Latest PHP / Packagist / npm ecosystem check
    out = []
    for pkg, eco in [("dompdf/dompdf", "Packagist"), ("codeigniter/framework", "Packagist"), ("jquery", "npm")]:
        data = http_post_json("https://api.osv.dev/v1/query", {"package": {"name": pkg, "ecosystem": eco}})
        for v in (data.get("vulns") or [])[:5]:
            vid = v.get("id", "")
            out.append({
                "source": "OSV.dev",
                "item_id": vid,
                "title": f"[{eco}] {pkg}: {v.get('summary') or vid}"[:220],
                "severity": "High",
                "epss": None,
                "kev": 0,
                "published_at": (v.get("published") or v.get("modified") or "")[:10],
                "url": f"https://osv.dev/vulnerability/{vid}",
                "summary": (v.get("details") or v.get("summary") or "")[:400],
            })
    return out


def fetch_exploit_db(limit=20):
    text = http_get_text("https://www.exploit-db.com/rss.xml")
    root = ET.fromstring(text)
    out = []
    for item in root.findall("./channel/item")[:limit]:
        title = item.findtext("title", "")
        link = item.findtext("link", "")
        pub = item.findtext("pubDate", "")
        out.append({
            "source": "Exploit-DB",
            "item_id": link.rstrip("/").split("/")[-1] or title[:40],
            "title": title[:220],
            "severity": "High",
            "epss": None,
            "kev": 0,
            "published_at": pub[:16],
            "url": link,
            "summary": (item.findtext("description", "") or "")[:400],
        })
    return out


def fetch_project_zero(limit=15):
    text = http_get_text("https://projectzero.google/feed.xml")
    root = ET.fromstring(text)
    out = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        title = link = pub = ""
        for child in el:
            ctag = child.tag.split("}")[-1]
            if ctag == "title" and not title:
                title = (child.text or "").strip()
            elif ctag == "link":
                href = (child.attrib.get("href") or "").strip()
                rel = child.attrib.get("rel", "alternate")
                if href and (rel in ("alternate", "") or not link):
                    link = href
                elif (child.text or "").strip() and not link:
                    link = (child.text or "").strip()
            elif ctag in ("pubDate", "published", "updated") and not pub:
                pub = (child.text or "").strip()
        if title or link:
            out.append({
                "source": "Google Project Zero",
                "item_id": link.rstrip("/").split("/")[-1] or title[:40],
                "title": title[:220],
                "severity": "Info",
                "epss": None,
                "kev": 0,
                "published_at": pub[:16],
                "url": link,
                "summary": "Zero-day / vulnerability research post from Google Project Zero.",
            })
        if len(out) >= limit:
            break
    return out

MATCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel_matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    intel_source TEXT NOT NULL,
    item_id TEXT NOT NULL,
    match_type TEXT NOT NULL,
    matched_target TEXT NOT NULL,
    build_name TEXT,
    build_number INTEGER,
    matched_at TEXT NOT NULL,
    UNIQUE(intel_source, item_id, match_type, matched_target)
);
"""


def sync_intel_matches(conn, ts):
    conn.executescript(MATCH_SCHEMA)
    conn.execute("DELETE FROM threat_intel_matches")

    has_sbom = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sbom_components'"
    ).fetchone()
    if has_sbom:
        # Trivy SBOM components match against Threat Intel title/summary
        conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_matches
                (intel_source, item_id, match_type, matched_target, build_name, build_number, matched_at)
            SELECT DISTINCT
                ti.source,
                ti.item_id,
                'TRIVY_SBOM',
                sc.name || COALESCE('@' || sc.version, ''),
                b.build_name,
                b.build_number,
                ?
            FROM threat_intel ti
            JOIN sbom_components sc
              ON LOWER(COALESCE(sc.tool_key, '')) LIKE '%trivy%'
             AND length(sc.name) >= 4
             AND LOWER(ti.title || ' ' || COALESCE(ti.summary, '')) LIKE '%' || LOWER(sc.name) || '%'
            LEFT JOIN builds b ON b.id = sc.build_id
            """,
            (ts,),
        )

    # Exact CVE match against Trivy/scanner findings
    conn.execute(
        """
        INSERT OR IGNORE INTO threat_intel_matches
            (intel_source, item_id, match_type, matched_target, build_name, build_number, matched_at)
        SELECT DISTINCT
            ti.source, ti.item_id, 'CVE', f.cve, b.build_name, b.build_number, ?
        FROM threat_intel ti
        JOIN findings f ON UPPER(f.cve) = UPPER(ti.item_id)
        LEFT JOIN builds b ON b.id = f.build_id
        WHERE ti.item_id LIKE 'CVE-%'
        """,
        (ts,),
    )

def main():
    ts = now_iso()
    all_rows = []
    with closing(sqlite3.connect(DB_PATH, timeout=20)) as c:
        c.execute("PRAGMA busy_timeout = 20000")
        c.executescript(SCHEMA)
        existing_cves = [
            r[0] for r in c.execute(
                "SELECT DISTINCT UPPER(cve) FROM findings WHERE cve LIKE 'CVE-%'"
            ).fetchall() if r[0]
        ]

    # Collect from each source independently so one timeout never stops others
    sources = [
        ("CISA KEV", fetch_cisa_kev),
        ("NIST NVD", fetch_nvd_recent),
        ("GitHub Advisories", fetch_github_advisories),
        ("OSV.dev", fetch_osv_sample),
        ("Exploit-DB", fetch_exploit_db),
        ("Google Project Zero", fetch_project_zero),
    ]
    kev_cves = []
    for name, fn in sources:
        try:
            rows = fn()
            if name == "CISA KEV":
                kev_cves = [r["item_id"] for r in rows[:25]]
            all_rows.extend(rows)
            print(f"[OK] {name}: {len(rows)} items")
        except Exception as exc:
            print(f"[WARN] {name} failed: {exc}")

    # FIRST.org EPSS for our project CVEs + latest KEV CVEs
    try:
        target_cves = list(dict.fromkeys(existing_cves + kev_cves))
        epss_rows = fetch_epss_for_cves(target_cves)
        all_rows.extend(epss_rows)
        print(f"[OK] FIRST.org EPSS: {len(epss_rows)} items")
    except Exception as exc:
        print(f"[WARN] FIRST.org EPSS failed: {exc}")

    with closing(sqlite3.connect(DB_PATH, timeout=20)) as c:
        c.execute("PRAGMA busy_timeout = 20000")
        c.executescript(SCHEMA)
        for r in all_rows:
            c.execute(
                """INSERT INTO threat_intel (source, item_id, title, severity, cvss, epss, kev, published_at, url, summary, fetched_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(source, item_id) DO UPDATE SET
                     title=excluded.title, severity=excluded.severity, cvss=COALESCE(excluded.cvss, threat_intel.cvss), epss=excluded.epss,
                     kev=excluded.kev, published_at=excluded.published_at, url=excluded.url,
                     summary=excluded.summary, fetched_at=excluded.fetched_at""",
                (r["source"], r["item_id"], r["title"], r["severity"], r.get("cvss"), r["epss"], r["kev"],
                 r["published_at"], r["url"], r["summary"], ts),
            )
        c.execute("""
            UPDATE threat_intel
            SET epss = COALESCE(epss, (
                SELECT t2.epss FROM threat_intel t2
                WHERE t2.item_id = threat_intel.item_id AND t2.epss IS NOT NULL LIMIT 1
            )),
            kev = MAX(kev, COALESCE((
                SELECT MAX(t2.kev) FROM threat_intel t2
                WHERE t2.item_id = threat_intel.item_id
            ), 0)),
            cvss = COALESCE(cvss, (
                SELECT t2.cvss FROM threat_intel t2
                WHERE t2.item_id = threat_intel.item_id AND t2.cvss IS NOT NULL LIMIT 1
            ))
            WHERE item_id LIKE 'CVE-%'
        """)
        sync_intel_matches(c, ts)
        c.commit()
    os.chmod(DB_PATH, 0o664)
    print(f"[DONE] Saved {len(all_rows)} threat intel items into {DB_PATH}")


if __name__ == "__main__":
    main()
