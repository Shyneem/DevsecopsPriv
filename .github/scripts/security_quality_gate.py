#!/usr/bin/env python3
"""Stage 7: Unified Security Quality Gate Evaluator (PEP 2 Section 3.2.3).

Terminates with exit code 1 if ANY of the following conditions occur:
  1. >= 1 Critical or High vulnerability in SAST (Bandit, Semgrep), SCA (Trivy FS, npm audit), or Container Image Scan (Trivy Image).
  2. >= 1 Critical/High confirmed security finding in DAST (OWASP ZAP riskcode >= 3 or failed runtime auth/5xx check).
  3. Unit test coverage failure (below minimum baseline threshold).
"""
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


MIN_BACKEND_COVERAGE = float(os.getenv("MIN_BACKEND_COVERAGE", "80.0"))
MIN_FRONTEND_COVERAGE = float(os.getenv("MIN_FRONTEND_COVERAGE", "75.0"))


def load_json(path: Path) -> dict | list | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def parse_backend_coverage(xml_path: Path) -> float | None:
    if not xml_path.exists():
        return None
    try:
        root = ET.parse(xml_path).getroot()
        line_rate = float(root.attrib.get("line-rate", "0"))
        return round(line_rate * 100.0, 2)
    except Exception:
        return None


def parse_frontend_lcov(lcov_path: Path) -> float | None:
    if not lcov_path.exists():
        return None
    lf_total = 0
    lh_total = 0
    for line in lcov_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("LF:"):
            lf_total += int(line.split(":", 1)[1].strip() or "0")
        elif line.startswith("LH:"):
            lh_total += int(line.split(":", 1)[1].strip() or "0")
    if lf_total == 0:
        return None
    return round((lh_total / lf_total) * 100.0, 2)


def parse_bandit(path: Path) -> tuple[int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict):
        return 0, 0, "MISSING"
    results = data.get("results", [])
    high = sum(1 for r in results if str(r.get("issue_severity", "")).upper() == "HIGH")
    crit = sum(1 for r in results if str(r.get("issue_severity", "")).upper() == "CRITICAL")
    return crit, high, "OK"


def parse_semgrep(path: Path) -> tuple[int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict):
        return 0, 0, "MISSING"
    results = data.get("results", [])
    crit = 0
    high = 0
    for item in results:
        extra = item.get("extra", {})
        sev = str(extra.get("severity", "")).upper()
        security_severity = (extra.get("metadata") or {}).get("security-severity")
        try:
            score = float(security_severity)
        except (TypeError, ValueError):
            score = None
        security_severity_label = str(security_severity).upper()
        if (
            (score is not None and score >= 9.0)
            or sev == "CRITICAL"
            or security_severity_label == "CRITICAL"
        ):
            crit += 1
        elif (
            (score is not None and score >= 7.0)
            or sev in ("ERROR", "HIGH")
            or security_severity_label == "HIGH"
        ):
            high += 1
    return crit, high, "OK"


def parse_trivy(path: Path) -> tuple[int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict):
        return 0, 0, "MISSING"
    crit = 0
    high = 0
    for res in data.get("Results", []) or []:
        for vuln in res.get("Vulnerabilities", []) or []:
            sev = str(vuln.get("Severity", "")).upper()
            if sev == "CRITICAL":
                crit += 1
            elif sev == "HIGH":
                high += 1
        for secret in res.get("Secrets", []) or []:
            sev = str(secret.get("Severity", "")).upper()
            if sev == "CRITICAL":
                crit += 1
            elif sev == "HIGH":
                high += 1
    return crit, high, "OK"


def parse_npm_audit(path: Path) -> tuple[int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), dict):
        return 0, 0, "MISSING"
    crit = 0
    high = 0
    for vuln in data["vulnerabilities"].values():
        severity = str(vuln.get("severity", "")).upper()
        if severity == "CRITICAL":
            crit += 1
        elif severity == "HIGH":
            high += 1
    return crit, high, "OK"


def parse_zap(path: Path) -> tuple[int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict):
        return 0, 0, "MISSING"
    crit = 0
    high = 0
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            risk = int(str(alert.get("riskcode", "0")) or "0")
            count = max(1, len(alert.get("instances", []) or []))
            if risk >= 4:
                crit += count
            elif risk == 3:
                high += count
    return crit, high, "OK"


def parse_runtime_dast(path: Path) -> tuple[int, int, int, str]:
    data = load_json(path)
    if not isinstance(data, dict):
        return 0, 0, 0, "MISSING"
    crit_list = data.get("critical_failures", []) or []
    warn_list = data.get("header_warnings", []) or []
    return len(crit_list), 0, len(warn_list), "OK"


def main() -> int:
    reports_dir = Path(os.getenv("REPORTS_DIR", "reports"))
    reports_dir.mkdir(parents=True, exist_ok=True)

    backend_cov = parse_backend_coverage(Path(os.getenv("BACKEND_COVERAGE_XML", "vuln-api/coverage.xml")))
    frontend_cov = parse_frontend_lcov(Path(os.getenv("FRONTEND_LCOV_PATH", "frontend/coverage/lcov.info")))

    checks = [
        ("SAST — Bandit (Python)", *parse_bandit(reports_dir / "bandit.json")),
        ("SAST — Semgrep (OWASP/Wazuh)", *parse_semgrep(reports_dir / "semgrep.json")),
        ("SCA — Trivy Filesystem (Deps)", *parse_trivy(reports_dir / "trivy-fs.json")),
        ("SCA — npm audit (all dependencies)", *parse_npm_audit(reports_dir / "npm-audit.json")),
        ("Container — Trivy Image (API)", *parse_trivy(reports_dir / "trivy-image-api.json")),
        ("Container — Trivy Image (Frontend)", *parse_trivy(reports_dir / "trivy-image-frontend.json")),
        ("DAST — OWASP ZAP Baseline", *parse_zap(reports_dir / "zap-report.json")),
    ]

    rt_crit, rt_high, rt_warn, rt_state = parse_runtime_dast(reports_dir / "dast-runtime-checks.json")

    blocking_reasons: list[str] = []
    md_lines = [
        "## 🛡️ Stage 7 — Security Quality Gate Summary",
        "",
        "### 1. Security Scanners (Blocking Threshold: `0 Critical`, `0 High`)",
        "",
        "| Control / Herramienta | Reporte | Críticas | Altas | Veredicto |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]

    for label, crit, high, state in checks:
        if state == "MISSING":
            verdict = "❌ MISSING REPORT"
            blocking_reasons.append(f"{label}: reporte no encontrado")
        elif crit > 0 or high > 0:
            verdict = "❌ BLOCKED"
            blocking_reasons.append(f"{label}: {crit} Críticas y {high} Altas detectadas")
        else:
            verdict = "✅ PASS"
        md_lines.append(f"| {label} | `{state}` | **{crit}** | **{high}** | {verdict} |")

    if rt_state == "MISSING":
        rt_verdict = "❌ MISSING REPORT"
        blocking_reasons.append("DAST Runtime Checks: reporte no encontrado")
    elif rt_crit > 0:
        rt_verdict = "❌ BLOCKED"
        blocking_reasons.append(f"DAST Runtime Checks: {rt_crit} fallos críticos de sesión/inyección")
    else:
        rt_verdict = f"✅ PASS ({rt_warn} avisos de cabeceras HTTP)"
    md_lines.append(f"| DAST — Verificación Runtime (Auth/Filtros/Headers) | `{rt_state}` | **{rt_crit}** | **{rt_high}** | {rt_verdict} |")

    md_lines.extend([
        "",
        "### 2. Cobertura de Pruebas Unitarias",
        "",
        "| Suite | Cobertura Medida | Umbral Mínimo | Veredicto |",
        "| :--- | :---: | :---: | :---: |",
    ])

    if backend_cov is None:
        blocking_reasons.append("Backend pytest coverage.xml no encontrado")
        md_lines.append(f"| Backend (`pytest`) | `N/A` | `{MIN_BACKEND_COVERAGE}%` | ❌ MISSING |")
    elif backend_cov < MIN_BACKEND_COVERAGE:
        blocking_reasons.append(f"Cobertura Backend insuficiente ({backend_cov}% < {MIN_BACKEND_COVERAGE}%)")
        md_lines.append(f"| Backend (`pytest`) | **{backend_cov}%** | `{MIN_BACKEND_COVERAGE}%` | ❌ BLOCKED |")
    else:
        md_lines.append(f"| Backend (`pytest`) | **{backend_cov}%** | `{MIN_BACKEND_COVERAGE}%` | ✅ PASS |")

    if frontend_cov is None:
        blocking_reasons.append("Frontend vitest lcov.info no encontrado")
        md_lines.append(f"| Frontend (`vitest`) | `N/A` | `{MIN_FRONTEND_COVERAGE}%` | ❌ MISSING |")
    elif frontend_cov < MIN_FRONTEND_COVERAGE:
        blocking_reasons.append(f"Cobertura Frontend insuficiente ({frontend_cov}% < {MIN_FRONTEND_COVERAGE}%)")
        md_lines.append(f"| Frontend (`vitest`) | **{frontend_cov}%** | `{MIN_FRONTEND_COVERAGE}%` | ❌ BLOCKED |")
    else:
        md_lines.append(f"| Frontend (`vitest`) | **{frontend_cov}%** | `{MIN_FRONTEND_COVERAGE}%` | ✅ PASS |")

    passed = len(blocking_reasons) == 0
    md_lines.append("")
    if passed:
        md_lines.append("### 🟢 Resultado Global: **QUALITY GATE APROBADO** (Habilitado paso a Producción)")
    else:
        md_lines.append("### 🔴 Resultado Global: **QUALITY GATE RECHAZADO (`exit 1`)**")
        md_lines.append("")
        md_lines.append("**Motivos de bloqueo:**")
        for reason in blocking_reasons:
            md_lines.append(f"- ❌ {reason}")

    summary_md = "\n".join(md_lines) + "\n"
    (reports_dir / "quality-gate-summary.md").write_text(summary_md, encoding="utf-8")
    (reports_dir / "quality-gate-summary.json").write_text(
        json.dumps({"passed": passed, "blocking_reasons": blocking_reasons, "backend_coverage": backend_cov, "frontend_coverage": frontend_cov}, indent=2),
        encoding="utf-8",
    )

    step_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fp:
            fp.write(summary_md)

    print(summary_md)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
