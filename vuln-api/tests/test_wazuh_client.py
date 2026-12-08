import ssl
from unittest.mock import MagicMock, patch

import pytest
import requests

from app import wazuh_client


def test_get_auth_header():
    headers = wazuh_client.get_auth_header("user", "password")
    assert "Authorization" in headers
    assert headers["Authorization"].startswith("Basic ")
    assert headers["Content-Type"] == "application/json"


def test_build_wazuh_ssl_context_enforces_tls12_and_cert_validation():
    ctx = wazuh_client.build_wazuh_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_create_wazuh_session_mounts_tls_adapter(monkeypatch):
    monkeypatch.setattr(wazuh_client, "VERIFY_SSL", True)
    session = wazuh_client.create_wazuh_session()
    try:
        adapter = session.get_adapter("https://localhost")
        assert isinstance(adapter, wazuh_client._WazuhTLSAdapter)
        assert adapter.ssl_context.minimum_version == ssl.TLSVersion.TLSv1_2
    finally:
        session.close()


def test_is_safe_url_requires_https_by_default(monkeypatch):
    monkeypatch.setattr(wazuh_client, "ALLOW_INSECURE_HTTP", False)
    monkeypatch.setattr(wazuh_client, "DOMAINS_ALLOWLIST", ["localhost"])
    assert wazuh_client.is_safe_url("https://localhost:9200") is True
    assert wazuh_client.is_safe_url("http://localhost:9200") is False
    assert wazuh_client.is_safe_url("https://evil.example.com") is False


def test_fetch_all_vulns_rejects_http_without_tls(monkeypatch):
    monkeypatch.setattr(wazuh_client, "ALLOW_INSECURE_HTTP", False)
    monkeypatch.setattr(wazuh_client, "DOMAINS_ALLOWLIST", ["localhost"])
    with pytest.raises(ValueError, match="URL no permitida"):
        wazuh_client.fetch_all_vulns("http://localhost:9200", "user", "pass")


def test_test_connection_rejects_http_without_tls(monkeypatch):
    monkeypatch.setattr(wazuh_client, "ALLOW_INSECURE_HTTP", False)
    monkeypatch.setattr(wazuh_client, "DOMAINS_ALLOWLIST", ["localhost"])
    assert wazuh_client.test_connection("http://localhost:9200", "user", "pass") is False


def _mock_session_context(mock_create_session):
    mock_session = MagicMock()
    mock_create_session.return_value.__enter__.return_value = mock_session
    return mock_session


@patch("app.wazuh_client.create_wazuh_session")
def test_fetch_all_vulns_success(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)

    mock_post_page1 = MagicMock()
    mock_post_page1.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {
            "hits": [
                {"_source": {"vuln_id": "1"}},
                {"_source": {"vuln_id": "2"}},
            ]
        },
    }

    mock_post_page2 = MagicMock()
    mock_post_page2.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": [{"_source": {"vuln_id": "3"}}]},
    }

    mock_post_page3 = MagicMock()
    mock_post_page3.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": []},
    }

    mock_session.post.side_effect = [mock_post_page1, mock_post_page2, mock_post_page3]

    results = wazuh_client.fetch_all_vulns("https://localhost", "user", "pass")

    assert len(results) == 3
    assert results == [{"vuln_id": "1"}, {"vuln_id": "2"}, {"vuln_id": "3"}]
    assert mock_session.post.call_count == 3

    mock_session.delete.assert_called_once()
    delete_kwargs = mock_session.delete.call_args[1]
    assert delete_kwargs["json"] == {"scroll_id": ["scroll_123"]}


@patch("app.wazuh_client.create_wazuh_session")
def test_fetch_all_vulns_delete_exception(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)

    mock_post_page1 = MagicMock()
    mock_post_page1.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": []},
    }
    mock_session.post.side_effect = [mock_post_page1]
    mock_session.delete.side_effect = Exception("Delete failed")

    results = wazuh_client.fetch_all_vulns("https://localhost", "user", "pass")
    assert len(results) == 0
    mock_session.delete.assert_called_once()


@patch("app.wazuh_client.create_wazuh_session")
def test_fetch_all_vulns_post_exception(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)
    mock_session.post.side_effect = requests.exceptions.HTTPError("Bad Request")

    with pytest.raises(requests.exceptions.HTTPError):
        wazuh_client.fetch_all_vulns("https://localhost", "user", "pass")


@patch("app.wazuh_client.create_wazuh_session")
def test_test_connection_success(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "OK"
    mock_session.get.return_value = mock_resp

    result = wazuh_client.test_connection("https://localhost", "user", "pass")
    assert result is True


@patch("app.wazuh_client.create_wazuh_session")
def test_test_connection_failure(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized"
    mock_session.get.return_value = mock_resp

    result = wazuh_client.test_connection("https://localhost", "user", "pass")
    assert result is False


@patch("app.wazuh_client.create_wazuh_session")
def test_test_connection_exception(mock_create_session):
    mock_session = _mock_session_context(mock_create_session)
    mock_session.get.side_effect = requests.exceptions.ConnectionError("Connection Refused")

    result = wazuh_client.test_connection("https://localhost", "user", "pass")
    assert result is False
