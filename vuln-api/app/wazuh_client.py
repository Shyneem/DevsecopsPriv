import base64
import os
import ssl
from typing import Optional
from urllib.parse import quote, urlparse

import requests
from requests.adapters import HTTPAdapter

VULN_INDEX = "wazuh-states-vulnerabilities-*"
VERIFY_SSL = os.getenv("VERIFY_SSL", "True").lower() == "true"
WAZUH_CA_BUNDLE = os.getenv("WAZUH_CA_BUNDLE") or None
ALLOW_INSECURE_HTTP = os.getenv("ALLOW_INSECURE_HTTP", "False").lower() == "true"
DOMAINS_ALLOWLIST = os.getenv("DOMAINS_ALLOWLIST", "localhost").split(",")


class _WazuhTLSAdapter(HTTPAdapter):
    """HTTPAdapter que aplica un ssl.SSLContext explícito en conexiones HTTPS hacia Wazuh."""

    def __init__(self, ssl_context: ssl.SSLContext, *args, **kwargs):
        self.ssl_context = ssl_context
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self.ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self.ssl_context
        return super().proxy_manager_for(*args, **kwargs)


def build_wazuh_ssl_context(ca_bundle: Optional[str] = None) -> ssl.SSLContext:
    """Construye un contexto TLS/SSL seguro (TLSv1.2+, validación de certificado y hostname)."""
    ca_path = ca_bundle or WAZUH_CA_BUNDLE
    ctx = ssl.create_default_context(cafile=ca_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def create_wazuh_session() -> requests.Session:
    """Crea una sesión requests configurada con TLS/SSL estricto hacia el indexador Wazuh."""
    session = requests.Session()
    if VERIFY_SSL:
        ssl_context = build_wazuh_ssl_context()
        session.mount("https://", _WazuhTLSAdapter(ssl_context))
        session.verify = WAZUH_CA_BUNDLE or True
    else:
        session.verify = VERIFY_SSL
    return session


def is_safe_url(url: str, allowlist: Optional[list[str]] = None) -> bool:
    """Valida esquema TLS (HTTPS por defecto) y que el host esté en la allowlist."""
    parsed = urlparse(url)
    allowed_schemes = ("https", "http") if ALLOW_INSECURE_HTTP else ("https",)
    if parsed.scheme not in allowed_schemes:
        return False
    allowed_hosts = allowlist if allowlist is not None else DOMAINS_ALLOWLIST
    return parsed.hostname in allowed_hosts


def get_auth_header(user, password):
    """Genera el header de autenticación en Base64."""
    auth_str = f"{user}:{password}"
    encoded_auth = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
    return {"Authorization": f"Basic {encoded_auth}", "Content-Type": "application/json"}


def fetch_all_vulns(indexer_url: str, wazuh_user: str, wazuh_password: str):
    if not is_safe_url(indexer_url):
        raise ValueError(f"URL no permitida: {indexer_url}")

    parsed = urlparse(indexer_url)
    safe_base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"

    # 1. Iniciamos el contexto de scroll
    url = f"{safe_base_url}/{VULN_INDEX}/_search?scroll=2m"
    headers = get_auth_header(wazuh_user, wazuh_password)
    body = {
        "size": 5000,  # Tamaño por lote
        "_source": True,
        "query": {"match_all": {}},
    }

    all_hits = []
    scroll_id = None
    with create_wazuh_session() as session:
        try:
            resp = session.post(url, json=body, headers=headers, timeout=300)
            resp.raise_for_status()

            data = resp.json()
            scroll_id = data.get("_scroll_id")
            hits = data.get("hits", {}).get("hits", [])

            while hits:
                all_hits.extend([h["_source"] for h in hits])
                print(f"Fetched {len(all_hits)} vulns...")

                # 2. Pedimos el siguiente lote
                scroll_resp = session.post(
                    f"{safe_base_url}/_search/scroll",
                    json={
                        "scroll": "2m",
                        "scroll_id": scroll_id,
                    },
                    headers=headers,
                    timeout=60,
                )
                scroll_resp.raise_for_status()

                scroll_data = scroll_resp.json()
                # Actualizamos el scroll_id y los hits para la siguiente iteración
                scroll_id = scroll_data.get("_scroll_id")
                hits = scroll_data.get("hits", {}).get("hits", [])

        finally:
            # 3. Limpieza: Liberar el scroll en el servidor
            if scroll_id:
                try:
                    session.delete(
                        f"{safe_base_url}/_search/scroll",
                        json={"scroll_id": [scroll_id]},
                        headers=headers,
                        timeout=10,
                    )
                except Exception as e:
                    print(f"Error limpiando scroll: {e}")

    return all_hits


def test_connection(indexer_url: str, wazuh_user: str, wazuh_password: str) -> bool:
    if not is_safe_url(indexer_url):
        print(f"Connection test failed: URL not allowed or missing HTTPS ({indexer_url})")
        return False
    try:
        parsed = urlparse(indexer_url)
        # Construir la URL garantizando que el path está debidamente sanitizado con quote()
        safe_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"

        headers = get_auth_header(wazuh_user, wazuh_password)
        with create_wazuh_session() as session:
            resp = session.get(
                safe_url,
                headers=headers,
                timeout=10,
            )
        print(f"Connection test response: {resp.status_code} - {resp.text}")
        return resp.status_code == 200
    except Exception as e:
        print(f"Error testing connection: {e}")
        return False