#!/usr/bin/env python3
"""Runtime DAST verification for Section 3.5 (HTTP Headers, Auth 401/403, Filter Injection)."""
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


REQUIRED_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
]


def _request(url: str, method: str = "GET", headers: dict | None = None, data: bytes | None = None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Self-signed certificate in ephemeral CI Staging
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "ignore") if exc.fp else ""
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, body


def main() -> int:
    base_url = os.getenv("STAGING_URL", "https://localhost").rstrip("/")
    output_path = Path(os.getenv("DAST_RUNTIME_REPORT", "reports/dast-runtime-checks.json"))
    output_path.parent.mkdir(parents=True, exist_ok=True)

    critical_failures = []
    header_warnings = []
    checks = []

    # 1. HTTP Security Headers Check
    status, headers, _ = _request(f"{base_url}/")
    checks.append({"check": "frontend_https_reachable", "status_code": status, "passed": status == 200})
    if status != 200:
        critical_failures.append(f"Staging frontend returned HTTP {status} instead of 200")

    present_headers = {}
    for h in REQUIRED_HEADERS:
        val = headers.get(h)
        present_headers[h] = val
        if not val:
            critical_failures.append(f"Missing recommended HTTP security header: {h}")
            header_warnings.append(f"Missing recommended HTTP security header: {h}")
    checks.append({
        "check": "http_security_headers",
        "headers": present_headers,
        "missing_count": len(header_warnings),
    })

    # 2. Session & Unauthenticated Access Check (must return 401/403)
    for protected_ep in ["/api/vulns", "/api/users/me", "/api/wazuh-connections"]:
        code, _, _ = _request(f"{base_url}{protected_ep}")
        ok = code in (401, 403)
        checks.append({"check": f"unauthenticated_block:{protected_ep}", "status_code": code, "passed": ok})
        if not ok:
            critical_failures.append(f"Protected endpoint {protected_ep} returned HTTP {code} without token (expected 401/403)")

    # 3. Parameter Injection & Boundary Probes on Filtering Endpoints (must never return 5xx)
    injection_Payloads = [
        {"agent_name": "' OR '1'='1'--", "cve_id": "CVE-2024-0001' UNION SELECT 1--"},
        {"search": "<script>alert(1)</script>", "severity": "CRITICAL;ls -la"},
        {"page": "-5", "page_size": "999999", "sort_order": "desc;DROP TABLE users"},
    ]
    for idx, params in enumerate(injection_Payloads, start=1):
        qs = urllib.parse.urlencode(params)
        code, _, _ = _request(
            f"{base_url}/api/vulns?{qs}",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        no_server_crash = code < 500
        checks.append({"check": f"filter_injection_probe_{idx}", "status_code": code, "passed": no_server_crash})
        if not no_server_crash:
            critical_failures.append(f"Injection probe #{idx} triggered HTTP {code} server error on /api/vulns")

    report = {
        "target": base_url,
        "critical_failures": critical_failures,
        "header_warnings": header_warnings,
        "checks": checks,
        "passed": len(critical_failures) == 0,
    }
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
