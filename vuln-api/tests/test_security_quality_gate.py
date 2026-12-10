import importlib.util
import json
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "security_quality_gate.py"
SPEC = importlib.util.spec_from_file_location("security_quality_gate", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
QUALITY_GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUALITY_GATE)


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
