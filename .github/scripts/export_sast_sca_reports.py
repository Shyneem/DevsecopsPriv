#!/usr/bin/env python3
"""Export scanner JSON reports as a combined JSON, SARIF, and HTML bundle."""
import html
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path


TOOL_NAMES = ("Bandit", "Semgrep", "Trivy", "pip-audit", "npm audit")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def read_report(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Cannot read scanner report {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Scanner report must contain a JSON object: {path}")
    return data


def report_list(data: dict, key: str) -> list:
    value = data.get(key) or []
    if not isinstance(value, list):
        raise ValueError(f"Expected '{key}' to be a JSON array")
    return value


def normalize_severity(value: object, security_score: object = None) -> str:
    try:
        score = float(security_score)
    except (TypeError, ValueError):
        score = None
    if score is not None:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0:
            return "LOW"

    severity = str(value or "").upper()
    if severity in ("CRITICAL",):
        return "CRITICAL"
    if severity in ("HIGH", "ERROR"):
        return "HIGH"
    if severity in ("MEDIUM", "MODERATE", "WARNING"):
        return "MEDIUM"
    if severity in ("LOW", "INFO", "NOTE"):
        return "LOW"
    return "UNKNOWN"


def semgrep_severity(extra: dict) -> str:
    metadata = extra.get("metadata") or {}
    return normalize_severity(extra.get("severity"), metadata.get("security-severity"))


def normalize_uri(value: object) -> str | None:
    if not value:
        return None
    uri = str(value).replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    if uri.startswith("/") or re.match(r"^[A-Za-z]:/", uri):
        raise ValueError(f"Scanner report contains an absolute path: {value}")
    return uri


def make_finding(
    tool: str,
    category: str,
    rule_id: object,
    severity: str,
    message: object,
    uri: object = None,
    line: object = None,
    vulnerability_id: object = None,
) -> dict:
    location = {}
    normalized_uri = normalize_uri(uri)
    if normalized_uri:
        location["uri"] = normalized_uri
    try:
        line_number = int(line)
    except (TypeError, ValueError):
        line_number = 0
    if line_number > 0:
        location["startLine"] = line_number
    finding = {
        "tool": tool,
        "category": category,
        "ruleId": str(rule_id or "unknown"),
        "severity": severity,
        "message": str(message or "Security finding"),
        "location": location,
    }
    if vulnerability_id:
        finding["vulnerabilityId"] = str(vulnerability_id)
    return finding


def collect_findings(reports_dir: Path) -> list[dict]:
    findings = []

    bandit = read_report(reports_dir / "bandit.json")
    for result in report_list(bandit, "results"):
        findings.append(
            make_finding(
                "Bandit",
                "SAST",
                result.get("test_id"),
                normalize_severity(result.get("issue_severity")),
                result.get("issue_text"),
                result.get("filename"),
                result.get("line_number"),
            )
        )

    semgrep = read_report(reports_dir / "semgrep.json")
    for result in report_list(semgrep, "results"):
        extra = result.get("extra") or {}
        findings.append(
            make_finding(
                "Semgrep",
                "SAST",
                result.get("check_id"),
                semgrep_severity(extra),
                extra.get("message"),
                result.get("path"),
                (result.get("start") or {}).get("line"),
            )
        )

    trivy = read_report(reports_dir / "trivy-fs.json")
    for result in report_list(trivy, "Results"):
        target = result.get("Target")
        for vulnerability in result.get("Vulnerabilities") or []:
            package = vulnerability.get("PkgName", "dependency")
            version = vulnerability.get("InstalledVersion", "")
            title = vulnerability.get("Title") or vulnerability.get("VulnerabilityID")
            findings.append(
                make_finding(
                    "Trivy",
                    "SCA",
                    vulnerability.get("VulnerabilityID"),
                    normalize_severity(vulnerability.get("Severity")),
                    f"{package} {version}: {title}",
                    target,
                    vulnerability_id=vulnerability.get("VulnerabilityID"),
                )
            )

    pip_audit = read_report(reports_dir / "pip-audit.json")
    for dependency in report_list(pip_audit, "dependencies"):
        for vulnerability in dependency.get("vulns") or []:
            fixes = ", ".join(vulnerability.get("fix_versions") or [])
            fix_text = f"; fixed in {fixes}" if fixes else ""
            package = f"{dependency.get('name')}=={dependency.get('version')}"
            advisory = vulnerability.get("id", "unknown advisory")
            findings.append(
                make_finding(
                    "pip-audit",
                    "SCA",
                    advisory,
                    "UNKNOWN",
                    f"{package} is affected by {advisory}{fix_text}",
                    "vuln-api/requirements.txt",
                    vulnerability_id=advisory,
                )
            )

    npm_audit = read_report(reports_dir / "npm-audit.json")
    vulnerabilities = npm_audit.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict):
        raise ValueError("npm audit report must contain a 'vulnerabilities' object")
    for package, vulnerability in vulnerabilities.items():
        advisories = [
            item.get("title") or item.get("name")
            for item in vulnerability.get("via") or []
            if isinstance(item, dict)
        ]
        details = "; ".join(dict.fromkeys(advisories))
        package_nodes = ", ".join(vulnerability.get("nodes") or [])
        message = f"{package}: {details or vulnerability.get('range', 'vulnerable version')}"
        if package_nodes:
            message = f"{message} ({package_nodes})"
        findings.append(
            make_finding(
                "npm audit",
                "SCA",
                f"npm/{package}",
                normalize_severity(vulnerability.get("severity")),
                message,
                "frontend/package-lock.json",
            )
        )

    return findings


def sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity in ("MEDIUM",):
        return "warning"
    return "note"


def build_sarif(findings: list[dict], tool_names: tuple[str, ...] = TOOL_NAMES) -> dict:
    runs = []
    for tool_name in tool_names:
        tool_findings = [item for item in findings if item["tool"] == tool_name]
        rules = {}
        results = []
        for finding in tool_findings:
            rule_id = finding["ruleId"]
            rules.setdefault(
                rule_id,
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": finding["message"][:200]},
                },
            )
            result = {
                "ruleId": rule_id,
                "level": sarif_level(finding["severity"]),
                "message": {"text": finding["message"]},
                "properties": {
                    "category": finding["category"],
                    "severity": finding["severity"],
                },
            }
            if finding.get("vulnerabilityId"):
                result["properties"]["vulnerabilityId"] = finding["vulnerabilityId"]
            location = finding["location"]
            if location.get("uri"):
                physical_location = {
                    "artifactLocation": {"uri": location["uri"]}
                }
                if location.get("startLine"):
                    physical_location["region"] = {"startLine": location["startLine"]}
                result["locations"] = [{"physicalLocation": physical_location}]
            results.append(result)
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }


def write_reports(
    reports_dir: Path,
    findings: list[dict],
    report_name: str = "sast-sca-report",
    report_title: str = "SAST/SCA Security Report",
    tool_names: tuple[str, ...] = TOOL_NAMES,
) -> None:
    counts = Counter(item["severity"] for item in findings)
    summary = {
        "version": 1,
        "summary": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        "findings": findings,
    }
    (reports_dir / f"{report_name}.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (reports_dir / f"{report_name}.sarif").write_text(
        json.dumps(build_sarif(findings, tool_names), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    table_rows = []
    for finding in findings:
        location = finding["location"].get("uri", "")
        if finding["location"].get("startLine"):
            location = f"{location}:{finding['location']['startLine']}"
        values = (
            finding["category"],
            finding["tool"],
            finding["severity"],
            finding["ruleId"],
            location,
            finding["message"],
        )
        table_rows.append(
            "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in values) + "</tr>"
        )
    rows = "\n".join(table_rows) or '<tr><td colspan="6">No findings</td></tr>'
    counters = " ".join(
        f"<li>{severity}: {counts.get(severity, 0)}</li>" for severity in SEVERITIES
    )
    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(report_title)}</title>
<style>
body {{ font: 16px system-ui, sans-serif; margin: 2rem; color: #17212b; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccd4dc; padding: .55rem; text-align: left; vertical-align: top; }}
th {{ background: #eaf0f5; }}
td:nth-child(3) {{ font-weight: 700; }}
ul {{ display: flex; gap: 1.5rem; list-style: none; padding: 0; }}
</style>
</head>
<body>
<h1>{html.escape(report_title)}</h1>
<p>Findings: {len(findings)}</p>
<ul>{counters}</ul>
<table>
<thead><tr><th>Category</th><th>Scanner</th><th>Severity</th><th>Rule / advisory</th><th>Location</th><th>Finding</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</body>
</html>
"""
    (reports_dir / f"{report_name}.html").write_text(document, encoding="utf-8")


def generate_reports(reports_dir: Path) -> None:
    findings = collect_findings(reports_dir)
    write_reports(reports_dir, findings)


def collect_image_findings(reports_dir: Path) -> list[dict]:
    findings = []
    images = (
        ("vulnapp-api", "trivy-image-api.json"),
        ("vulnapp-frontend", "trivy-image-frontend.json"),
    )
    for image_name, report_name in images:
        report = read_report(reports_dir / report_name)
        for result in report_list(report, "Results"):
            for vulnerability in result.get("Vulnerabilities") or []:
                package = vulnerability.get("PkgName", "package")
                version = vulnerability.get("InstalledVersion", "")
                title = vulnerability.get("Title") or vulnerability.get("VulnerabilityID")
                fixed_version = vulnerability.get("FixedVersion")
                fix_text = f"; fixed in {fixed_version}" if fixed_version else ""
                vulnerability_id = vulnerability.get("VulnerabilityID")
                findings.append(
                    make_finding(
                        "Trivy",
                        "Container Image",
                        vulnerability_id,
                        normalize_severity(vulnerability.get("Severity")),
                        f"{image_name}: {package} {version}: {title}{fix_text}",
                        image_name,
                        vulnerability_id=vulnerability_id,
                    )
                )
    return findings


def generate_image_scan_reports(reports_dir: Path) -> None:
    findings = collect_image_findings(reports_dir)
    write_reports(
        reports_dir,
        findings,
        report_name="image-scan-report",
        report_title="Container Image Scan Report",
        tool_names=("Trivy",),
    )


def main() -> int:
    arguments = sys.argv[1:]
    image_scan_only = "--image-scan-only" in arguments
    arguments = [argument for argument in arguments if argument != "--image-scan-only"]
    reports_dir = Path(arguments[0] if arguments else os.getenv("REPORTS_DIR", "reports"))
    if image_scan_only:
        generate_image_scan_reports(reports_dir)
    else:
        generate_reports(reports_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
