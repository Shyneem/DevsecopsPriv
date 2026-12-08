from unittest.mock import patch

from app.auth import hash_password
from app.crypto import encrypt
from app.models import User, WazuhConnection, WazuhVulnerability


def _setup_user_and_headers(client, db_session):
    user = User(
        username="secadmin",
        password_hash=hash_password("SecPass123!"),
        is_active=True,
        role="system_admin",
    )
    db_session.add(user)
    db_session.commit()
    res = client.post("/auth/login", data={"username": "secadmin", "password": "SecPass123!"})
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_filter_vulns_prevents_sqli_and_escapes_like_wildcards(client, db_session):
    headers = _setup_user_and_headers(client, db_session)
    conn = WazuhConnection(
        name="wazuh-sec",
        indexer_url="https://wazuh.local:9200",
        wazuh_user="admin",
        wazuh_password=encrypt("secret"),
        is_active=True,
    )
    db_session.add(conn)
    db_session.commit()
    db_session.refresh(conn)

    vuln_literal = WazuhVulnerability(
        connection_id=conn.id,
        agent_id="001",
        agent_name="node_100%_secure",
        cve_id="CVE-2026-9001",
        package_name="openssl",
        package_version="3.0.0",
        severity="HIGH",
        status="ACTIVE",
        description="100% literal match",
    )
    vuln_other = WazuhVulnerability(
        connection_id=conn.id,
        agent_id="002",
        agent_name="node-alpha",
        cve_id="CVE-2026-9002",
        package_name="curl",
        package_version="8.0.0",
        severity="LOW",
        status="ACTIVE",
        description="normal vulnerability",
    )
    db_session.add_all([vuln_literal, vuln_other])
    db_session.commit()

    # SQLi payload in search and filter fields must not bypass filtering or crash
    sqli_res = client.get(
        "/vulns?page=1&page_size=25&search=' OR '1'='1&sort_by=id; DROP TABLE wazuh_vulnerabilities;--",
        headers=headers,
    )
    assert sqli_res.status_code == 200
    assert sqli_res.json()["total"] == 0

    # Wildcard characters % and _ must be escaped instead of matching all rows
    wildcard_res = client.get("/vulns?page=1&page_size=25&search=100%25", headers=headers)
    assert wildcard_res.status_code == 200
    assert wildcard_res.json()["total"] == 1
    assert wildcard_res.json()["items"][0]["cve_id"] == "CVE-2026-9001"

    # Validation bounds on limit and sort_order
    assert client.get("/vulns?limit=-1", headers=headers).status_code == 422
    assert client.get("/vulns?sort_order=invalid", headers=headers).status_code == 422


@patch("app.main.test_connection", return_value=True)
def test_create_connection_rejects_insecure_http_url(mock_test, client, db_session, monkeypatch):
    monkeypatch.setattr("app.main.DOMAINS_ALLOWLIST", ["localhost", "wazuh.local"])
    headers = _setup_user_and_headers(client, db_session)

    res = client.post(
        "/wazuh-connections",
        json={
            "name": "insecure-conn",
            "indexer_url": "http://wazuh.local:9200",
            "wazuh_user": "admin",
            "wazuh_password": "secret",
        },
        headers=headers,
    )
    assert res.status_code == 400
    assert "HTTPS" in res.json()["detail"]
    mock_test.assert_not_called()
