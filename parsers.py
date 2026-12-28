"""Scanner adapters. Each returns (findings by fingerprint, safe copy of report)."""
import hashlib
import html
import json
import re

SEVERITY = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "MODERATE": "Medium",
    "LOW": "Low",
    "INFO": "Informational",
    "INFORMATIONAL": "Informational",
    "NONE": "Informational",
    "UNKNOWN": "Medium",
}
SEMGREP = {
    "CRITICAL": "Critical",
    "ERROR": "High",
    "HIGH": "High",
    "WARNING": "Medium",
    "MEDIUM": "Medium",
    "INFO": "Low",
    "LOW": "Low",
}
ZAP = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}


def norm_severity(value, default="Medium"):
    return SEVERITY.get(str(value or "").strip().upper(), default)


def fp(*parts):
    return hashlib.sha256("|".join(str(p or "") for p in parts).encode()).hexdigest()


def text(value):
    return html.unescape(re.sub(r"<[^>]+>", " ", value or "")).strip()


class Found(dict):
    skip = ()  # files the scanner could not read: do not mark these Fixed


class Everything:
    def __contains__(self, _):
        return True


def gitleaks(data):
    if not isinstance(data, list):
        raise ValueError("not a Gitleaks report")
    found = {}
    for x in data:
        x.pop("Secret", None)  # never store secret values
        x.pop("Match", None)
        key = fp(x.get("Fingerprint") or f"{x['File']}:{x['RuleID']}:{x.get('StartLine')}")
        found[key] = dict(
            severity="High",
            title=f"Secret detected: {x['RuleID']}"[:500],
            description=x.get("Description"),
            file_path=x.get("File"),
            line=x.get("StartLine"),
            cwe="CWE-798",
            remediation="Rotate this secret, then remove it from code and history.",
        )
    return found, data


def trivy(data):
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ValueError("not a Trivy report")
    found = {}
    for r in data.get("Results") or []:
        target = r.get("Target")
        for v in r.get("Vulnerabilities") or []:
            vid, pkg = v["VulnerabilityID"], v.get("PkgName")
            scores = v.get("CVSS") or {}
            cvss = (scores.get("nvd") or {}).get("V3Score") or max(
                (s.get("V3Score") or 0 for s in scores.values()), default=0
            ) or None
            fixed = v.get("FixedVersion")
            found[fp("vuln", target, v.get("PkgPath"), pkg, vid)] = dict(
                severity=norm_severity(v.get("Severity"), "Medium"),
                title=f"{vid} in {pkg} {v.get('InstalledVersion', '')}"[:500],
                description=v.get("Description") or v.get("Title"),
                file_path=target,
                cve=vid if vid.startswith("CVE-") else None,
                cvss=cvss,
                cwe=(v.get("CweIDs") or [None])[0],
                remediation=f"Upgrade {pkg} to {fixed}" if fixed else "No fix released yet.",
            )
        for m in r.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            found[fp("config", target, m["ID"], line)] = dict(
                severity=norm_severity(m.get("Severity"), "Medium"),
                title=f"{m['ID']}: {m.get('Title')}"[:500],
                file_path=target,
                line=line,
                description=m.get("Description"),
                remediation=m.get("Resolution"),
            )
        for s in r.get("Secrets") or []:
            s.pop("Match", None)
            s.pop("Code", None)
            found[fp("secret", target, s.get("RuleID"), s.get("StartLine"))] = dict(
                severity=norm_severity(s.get("Severity"), "High"),
                title=f"Secret detected: {s.get('RuleID')}"[:500],
                file_path=target,
                line=s.get("StartLine"),
                cwe="CWE-798",
                remediation="Rotate this secret and remove it from code.",
            )
    return found, data


def semgrep(data):
    found, seen = Found(), {}
    for r in data["results"]:
        extra = r["extra"]
        code = extra.pop("lines", "")  # may hold secrets: never stored
        line = r["start"]["line"]
        if not code or code == "requires login":
            code = line
        base = (r["check_id"], r["path"], str(code).strip())
        seen[base] = seen.get(base, 0) + 1
        cwe = (extra.get("metadata") or {}).get("cwe")
        cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
        extra.pop("metavars", None)
        found[fp(*base, seen[base])] = dict(
            severity=SEMGREP.get(str(extra.get("severity") or "").upper(), "Medium"),
            title=r["check_id"].split(".")[-1][:500],
            description=extra.get("message"),
            file_path=r["path"],
            line=line,
            cwe=str(cwe)[:50] if cwe else None,
            remediation=extra.get("fix") or "Review the code against this rule.",
        )
    errors = data.get("errors") or []
    if errors:
        paths = {e.get("path") for e in errors}
        found.skip = Everything() if None in paths else paths
    return found, data


def zap(data):
    found = Found()
    for site in data["site"]:
        for a in site.get("alerts") or []:
            instances = a.get("instances") or []
            for i in instances:
                i.pop("evidence", None)
                i.pop("attack", None)
            uri = instances[0].get("uri", "") if instances else site.get("@name", "")
            cwe = str(a.get("cweid", ""))
            found[fp(site.get("@name"), a.get("alertRef") or a["pluginid"])] = dict(
                severity=ZAP.get(str(a.get("riskcode")), "Medium"),
                title=(a.get("name") or a.get("alert"))[:500],
                description=text(a.get("desc")),
                file_path=uri.split("?")[0][:500],
                cwe=f"CWE-{cwe}" if cwe.isdigit() and cwe not in ("0",) else None,
                remediation=text(a.get("solution")),
            )
    return found, data


def sarif(data):
    found = {}
    levels = {"error": "High", "warning": "Medium", "note": "Low", "none": "Informational"}
    for run in data["runs"]:
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules") or []}
        for r in run.get("results") or []:
            rid = r.get("ruleId", "unknown")
            if not str(rid).startswith("Tainted"):
                continue  # Psalm: keep real taint flows, skip CI3 runtime noise
            loc = ((r.get("locations") or [{}])[0]).get("physicalLocation") or {}
            path = (loc.get("artifactLocation") or {}).get("uri")
            line = (loc.get("region") or {}).get("startLine")
            msg = (r.get("message") or {}).get("text", "")
            found[fp(rid, path, line, msg)] = dict(
                severity=levels.get(str(r.get("level") or "").lower(), "Medium"),
                title=str((rules.get(rid) or {}).get("name") or rid)[:500],
                description=msg,
                file_path=path,
                line=line,
                remediation=(rules.get(rid) or {}).get("helpUri"),
            )
    return found, data


def retire(data):
    found = {}
    files = data.get("data", []) if isinstance(data, dict) else data
    for f in files:
        for r in f.get("results") or []:
            for v in r.get("vulnerabilities") or []:
                ids = v.get("identifiers") or {}
                cve = (ids.get("CVE") or [None])[0]
                found[fp(f.get("file"), r.get("component"), cve, ids.get("summary"))] = dict(
                    severity=norm_severity(v.get("severity"), "Medium"),
                    title=f"{r.get('component')} {r.get('version')}: {cve or 'known vulnerability'}"[:500],
                    description=ids.get("summary"),
                    file_path=f.get("file"),
                    cve=cve,
                    remediation=f"Upgrade to {v['below']} or later" if v.get("below") else "Upgrade the library.",
                )
    return found, data


PARSERS = {
    "gitleaks": gitleaks,
    "trivy": trivy,
    "trivy-sbom": trivy,
    "syft-sbom": trivy,
    "semgrep": semgrep,
    "zap": zap,
    "psalm": sarif,
    "retire": retire,
}


def parse(tool, raw: bytes):
    found, safe = PARSERS[tool](json.loads(raw))
    return found, json.dumps(safe).encode()
