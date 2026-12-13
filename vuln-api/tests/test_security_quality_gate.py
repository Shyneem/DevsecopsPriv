import importlib.util
import json
from pathlib import Path

import pytest


SCRIPT_PATH = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "security_quality_gate.py"
SPEC = importlib.util.spec_from_file_location("security_quality_gate", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
QUALITY_GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUALITY_GATE)

EXPORTER_PATH = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "export_sast_sca_reports.py"
EXPORTER_SPEC = importlib.util.spec_from_file_location("export_sast_sca_reports", EXPORTER_PATH)
assert EXPORTER_SPEC is not None and EXPORTER_SPEC.loader is not None
EXPORTER = importlib.util.module_from_spec(EXPORTER_SPEC)
EXPORTER_SPEC.loader.exec_module(EXPORTER)


def test_parse_npm_audit_counts_only_high_and_critical(tmp_path):
    report = tmp_path / "npm-audit.json"
    report.write_text(
        json.dumps(
            {
                "vulnerabilities": {
                    "critical-package": {"severity": "critical"},
                    "high-package": {"severity": "high"},
                    "moderate-package": {"severity": "moderate"},
                }
            }
        ),
        encoding="utf-8",
    )

    assert QUALITY_GATE.parse_npm_audit(report) == (1, 1, "OK")


def test_parse_npm_audit_accepts_empty_report_and_rejects_missing_report(tmp_path):
    report = tmp_path / "npm-audit.json"
    report.write_text(json.dumps({"vulnerabilities": {}}), encoding="utf-8")

    assert QUALITY_GATE.parse_npm_audit(report) == (0, 0, "OK")
    assert QUALITY_GATE.parse_npm_audit(tmp_path / "missing.json") == (0, 0, "MISSING")


def test_parse_semgrep_uses_cvss_security_severity(tmp_path):
    report = tmp_path / "semgrep.json"
    report.write_text(
        json.dumps(
            {
                "results": [
                    {"extra": {"severity": "WARNING", "metadata": {"security-severity": "9.1"}}},
                    {"extra": {"severity": "WARNING", "metadata": {"security-severity": "7.0"}}},
                    {"extra": {"severity": "WARNING", "metadata": {"security-severity": "5.0"}}},
                ]
            }
        ),
        encoding="utf-8",
    )

    assert QUALITY_GATE.parse_semgrep(report) == (1, 1, "OK")


@pytest.mark.parametrize(
    ("report_name", "finding"),
    [
        (
            "bandit.json",
            {"results": [{"issue_severity": "HIGH", "test_id": "B101", "issue_text": "Finding"}]},
        ),
        (
            "trivy-fs.json",
            {"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL", "VulnerabilityID": "CVE-1"}]}]},
        ),
        (
            "trivy-image-api.json",
            {"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL", "VulnerabilityID": "CVE-2"}]}]},
        ),
        (
            "trivy-image-frontend.json",
            {"Results": [{"Vulnerabilities": [{"Severity": "HIGH", "VulnerabilityID": "CVE-3"}]}]},
        ),
    ],
)
def test_quality_gate_blocks_high_or_critical_findings(tmp_path, monkeypatch, report_name, finding):
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setenv("REPORTS_DIR", str(reports))
    monkeypatch.setenv("BACKEND_COVERAGE_XML", str(tmp_path / "coverage.xml"))
    monkeypatch.setenv("FRONTEND_LCOV_PATH", str(tmp_path / "lcov.info"))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    (tmp_path / "coverage.xml").write_text('<coverage line-rate="1.0" />', encoding="utf-8")
    (tmp_path / "lcov.info").write_text("LF:1\nLH:1\n", encoding="utf-8")

    clean_reports = {
        "bandit.json": {"results": []},
        "semgrep.json": {"results": []},
        "trivy-fs.json": {"Results": []},
        "npm-audit.json": {"vulnerabilities": {}},
        "trivy-image-api.json": {"Results": []},
        "trivy-image-frontend.json": {"Results": []},
        "zap-report.json": {"site": []},
        "dast-runtime-checks.json": {"critical_failures": [], "header_warnings": []},
    }
    clean_reports[report_name] = finding
    for name, report in clean_reports.items():
        (reports / name).write_text(json.dumps(report), encoding="utf-8")

    assert QUALITY_GATE.main() == 1


def test_exporter_writes_json_sarif_and_escaped_html(tmp_path):
    reports = {
        "bandit.json": {
            "results": [
                {
                    "issue_severity": "HIGH",
                    "test_id": "B101",
                    "issue_text": "<script>alert(1)</script>",
                    "filename": "vuln-api/app/auth.py",
                    "line_number": 12,
                }
            ]
        },
        "semgrep.json": {"results": []},
        "trivy-fs.json": {
            "Results": [
                {
                    "Target": "vuln-api/requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-1",
                            "PkgName": "example",
                            "InstalledVersion": "1.0",
                            "Severity": "CRITICAL",
                            "Title": "Example advisory",
                        }
                    ],
                }
            ]
        },
        "pip-audit.json": {"dependencies": []},
        "npm-audit.json": {"vulnerabilities": {}},
    }
    for name, report in reports.items():
        (tmp_path / name).write_text(json.dumps(report), encoding="utf-8")

    EXPORTER.generate_reports(tmp_path)

    json_report = json.loads((tmp_path / "sast-sca-report.json").read_text(encoding="utf-8"))
    sarif_report = json.loads((tmp_path / "sast-sca-report.sarif").read_text(encoding="utf-8"))
    html_report = (tmp_path / "sast-sca-report.html").read_text(encoding="utf-8")
    assert json_report["summary"]["CRITICAL"] == 1
    assert json_report["summary"]["HIGH"] == 1
    assert sarif_report["version"] == "2.1.0"
    assert len(sarif_report["runs"]) == 5
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_report
    assert "<script>alert(1)</script>" not in html_report


def test_exporter_writes_container_image_scan_reports(tmp_path, monkeypatch):
    (tmp_path / "trivy-image-api.json").write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-1",
                                "PkgName": "openssl",
                                "InstalledVersion": "1.0",
                                "FixedVersion": "1.1",
                                "Severity": "CRITICAL",
                                "Title": "OpenSSL vulnerability",
                            },
                            {
                                "VulnerabilityID": "CVE-2",
                                "PkgName": "python-package",
                                "InstalledVersion": "2.0",
                                "Severity": "HIGH",
                                "Title": "Python package vulnerability",
                            },
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "trivy-image-frontend.json").write_text(
        json.dumps({"Results": []}),
        encoding="utf-8",
    )

    monkeypatch.setattr(EXPORTER.sys, "argv", ["export_sast_sca_reports.py", "--image-scan-only", str(tmp_path)])
    assert EXPORTER.main() == 0

    json_report = json.loads((tmp_path / "image-scan-report.json").read_text(encoding="utf-8"))
    sarif_report = json.loads((tmp_path / "image-scan-report.sarif").read_text(encoding="utf-8"))
    html_report = (tmp_path / "image-scan-report.html").read_text(encoding="utf-8")
    assert json_report["summary"]["CRITICAL"] == 1
    assert json_report["summary"]["HIGH"] == 1
    assert all(finding["category"] == "Container Image" for finding in json_report["findings"])
    assert len(sarif_report["runs"]) == 1
    assert len(sarif_report["runs"][0]["results"]) == 2
    assert "CVE-1" in html_report
    assert "fixed in 1.1" in html_report
