"""Authenticate certificate assertions from the selected NPM host."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from ssl import CERT_REQUIRED, SSLError, SSLObject, SSLSocket
from urllib.parse import urlsplit

from aiohttp.web import Request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from hass_nabucasa.remote import is_cloud_request
from homeassistant.exceptions import HomeAssistantError

from .const import CONF_NPM
from .storage_keys import KEY_CONFIG_ENTRY

KEY_NPM_MTLS = "client_certificate_exception"
NPM_MTLS_HEADER = "X-IP-Ban-Manager-Client-Verified"
_PATH_FIELDS = ("client_ca", "upstream_ca", "proxy_certificate", "proxy_key")


def npm_client_ca_upload(pem: str, *, server_trust: bool = False) -> dict[str, bytes]:
    """Build an unused NPM custom certificate entry from public CA certificates."""
    try:
        if len(pem) > 32768 or "PRIVATE KEY" in pem:
            raise ValueError
        authorities = x509.load_pem_x509_certificates(pem.encode("ascii"))
        now = datetime.now(UTC)
        if not authorities or not all(
            (
                server_trust
                or cert.extensions.get_extension_for_class(
                    x509.BasicConstraints
                ).value.ca
            )
            and cert.not_valid_before_utc <= now < cert.not_valid_after_utc
            for cert in authorities
        ):
            raise ValueError
    except (ValueError, x509.ExtensionNotFound) as err:
        raise HomeAssistantError(
            "Provide valid public client CA certificates in PEM format."
        ) from err
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "ipbm-client-ca.invalid")]
    )
    carrier = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return {
        "certificate": carrier.public_bytes(serialization.Encoding.PEM),
        "certificate_key": key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "intermediate_certificate": b"".join(
            cert.public_bytes(serialization.Encoding.PEM) for cert in authorities
        ),
    }


def normalize_npm_mtls(value: object, host_id: int) -> dict[str, object]:
    """Validate the request without interpolating arbitrary Nginx syntax."""
    if not isinstance(value, Mapping):
        raise HomeAssistantError("Client certificate settings must be an object.")
    result: dict[str, object] = {
        "host_id": host_id,
        "exception_enabled": value.get("exception_enabled") is not False,
    }
    for key in _PATH_FIELDS:
        path = str(value.get(key) or "").strip()
        if not re.fullmatch(r"/[A-Za-z0-9_./-]{1,255}", path) or ".." in path.split(
            "/"
        ):
            raise HomeAssistantError(f"Enter an absolute NPM container path for {key}.")
        result[key] = path
    fingerprint = (
        str(value.get("proxy_fingerprint") or "").replace(":", "").strip().lower()
    )
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise HomeAssistantError(
            "Enter the SHA-256 fingerprint of NPM's upstream client certificate."
        )
    result["proxy_fingerprint"] = fingerprint
    if value.get("wizard_peer_ca"):
        result["wizard_peer_ca"] = str(value["wizard_peer_ca"])
    probe = value.get("listener_probe")
    if isinstance(probe, str) and re.fullmatch(r"[a-f0-9]{48}", probe):
        result["listener_probe"] = probe
    ca_id = value.get("client_ca_id")
    if (
        type(ca_id) is int
        and ca_id > 0
        and result["client_ca"] == f"/data/custom_ssl/npm-{ca_id}/fullchain.pem"
    ):
        result["client_ca_id"] = ca_id
    return result


def selected_npm_mtls(config: Mapping[str, object], host_id: int) -> dict[str, object]:
    """Never copy certificate settings to a different proxy host."""
    value = config.get(KEY_NPM_MTLS)
    if not host_id or not isinstance(value, Mapping) or value.get("host_id") != host_id:
        return {}
    return normalize_npm_mtls(value, host_id)


def npm_mtls_upstream_rules(settings: Mapping[str, object], origin: str) -> list[str]:
    """Require verified TLS and present the dedicated proxy identity upstream."""
    upstream = urlsplit(origin)
    if upstream.scheme != "https" or not upstream.hostname:
        raise HomeAssistantError(
            "NPM client certificate access requires an HTTPS Home Assistant upstream."
        )
    tls_name = (
        f"ipbm-npm-upstream-{settings['host_id']}.invalid"
        if settings.get("listener_probe")
        else upstream.hostname
    )
    return [
        f"proxy_ssl_trusted_certificate {settings['upstream_ca']};",
        "proxy_ssl_verify on;",
        # An upstream TLS session may be cached by another proxy host.
        "proxy_ssl_session_reuse off;",
        "proxy_ssl_server_name on;",
        f"proxy_ssl_name {tls_name};",
        f"proxy_ssl_certificate {settings['proxy_certificate']};",
        f"proxy_ssl_certificate_key {settings['proxy_key']};",
    ]


def npm_mtls_tls_rules(settings: Mapping[str, object], origin: str) -> list[str]:
    """Verify phone certificates and overwrite the phone verification header."""
    return [
        f"ssl_client_certificate {settings['client_ca']};",
        "ssl_verify_client optional;",
        *npm_mtls_upstream_rules(settings, origin),
        f'more_set_input_headers "{NPM_MTLS_HEADER}: $ssl_client_verify";',
    ]


def npm_request_has_verified_client(request: Request | None) -> bool:
    """Validate the proxy assertion against a pinned NPM mTLS connection."""
    if request is None or is_cloud_request.get():
        return False
    headers = getattr(request, "headers", None)
    if (
        headers is None
        or not hasattr(headers, "getall")
        or headers.getall(NPM_MTLS_HEADER, []) != ["SUCCESS"]
    ):
        return False
    entry = request.app.get(KEY_CONFIG_ENTRY)
    if entry is None:
        return False
    config = entry.options.get(CONF_NPM, entry.data.get(CONF_NPM, {}))
    if not isinstance(config, Mapping) or config.get("enabled") is not True:
        return False
    settings = config.get(KEY_NPM_MTLS)
    if (
        not isinstance(settings, Mapping)
        or settings.get("exception_enabled") is False
        or not settings.get("host_id")
        or settings.get("host_id") != config.get("proxy_host_id")
    ):
        return False
    return npm_request_has_pinned_proxy(request, settings)


def npm_request_has_pinned_proxy(
    request: Request, settings: Mapping[str, object]
) -> bool:
    """Check the authenticated upstream transport independently of headers."""
    expected = settings.get("proxy_fingerprint")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False
    transport = request.transport
    tls = transport.get_extra_info("ssl_object") if transport is not None else None
    if (
        not isinstance(tls, (SSLObject, SSLSocket))
        or tls.context.verify_mode != CERT_REQUIRED
    ):
        return False
    try:
        cert = tls.getpeercert(binary_form=True)
    except (SSLError, ValueError):
        return False
    return bool(cert and compare_digest(sha256(cert).hexdigest(), expected))
