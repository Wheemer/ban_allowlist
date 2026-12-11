"""Generate separate device and NPM-to-Home-Assistant identities."""

import base64
import ssl
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from aiohttp.web import TCPSite
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError

from .link_certificates import _publish_once, issue_link_certificate
from .npm_mtls import npm_client_ca_upload

NPM_LISTENER_PORT = 18123
NPM_LISTENER_SITES = "ip_ban_manager_npm_listener_sites"
NPM_LISTENER_PROOF = "ip_ban_manager_npm_listener_proof"


def _listener_paths(config_dir: str, host_id: int) -> tuple[Path, Path, Path]:
    directory = (
        Path(config_dir)
        / ".storage"
        / f"ip_ban_manager_npm_proxy_{host_id}_certificates"
    )
    return (
        directory / "server.pem",
        directory / "server.key",
        directory / "client-ca.pem",
    )


def _listener_certificate(config_dir: str, host_id: int) -> bytes:
    certificate, private_key, _ = _listener_paths(config_dir, host_id)
    address = x509.DNSName(f"ipbm-npm-upstream-{host_id}.invalid")
    if not certificate.exists() and not private_key.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "IP Ban Manager NPM upstream")]
        )
        now = datetime.now(UTC)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([address]), critical=False)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True
            )
            .sign(key, hashes.SHA256())
        )
        _publish_once(
            private_key,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        _publish_once(certificate, leaf.public_bytes(serialization.Encoding.PEM))
    pem = certificate.read_bytes()
    leaf = x509.load_pem_x509_certificate(pem)
    if (
        address
        not in leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    ):
        raise ValueError(
            "The saved NPM listener certificate is for a different origin."
        )
    return pem


def _listener_context(config_dir: str, host_id: int) -> ssl.SSLContext:
    certificate, private_key, peer_ca = _listener_paths(config_dir, host_id)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(peer_ca)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


async def async_start_npm_listener(hass: HomeAssistant, host_id: int) -> None:
    """Add a separate mutually authenticated TLS site to Core's HTTP app."""
    if hass.data.get(NPM_LISTENER_SITES):
        return
    runner = getattr(hass.http, "runner", None)
    if runner is None:
        raise HomeAssistantError("Home Assistant's HTTP server is not ready.")
    sites = []
    try:
        context = await hass.async_add_executor_job(
            _listener_context, hass.config.config_dir, host_id
        )
        configured_hosts = hass.http.server_host
        hosts: tuple[str | None, ...] = (
            tuple(configured_hosts) if configured_hosts else (None,)
        )
        for host in hosts:
            site = TCPSite(runner, host, NPM_LISTENER_PORT, ssl_context=context)
            sites.append(site)
            await site.start()
    except (OSError, RuntimeError) as err:
        for site in sites:
            if site in runner.sites:
                await site.stop()
        raise HomeAssistantError(
            "Could not start the separate NPM HTTPS listener."
        ) from err
    hass.data[NPM_LISTENER_SITES] = sites


async def async_stop_npm_listener(hass: HomeAssistant) -> None:
    """Remove only our TLS site, preserving Core's normal listener."""
    runner = getattr(hass.http, "runner", None)
    for site in hass.data.pop(NPM_LISTENER_SITES, ()):
        if runner is not None and site in runner.sites:
            await site.stop()
    hass.data.pop(NPM_LISTENER_PROOF, None)


def create_npm_wizard_material(config_dir: str, host_id: int):
    """Generate credentials without reading the Home Assistant server private key."""
    device = issue_link_certificate(config_dir, f"npm_device_{host_id}", "NPM device")
    proxy = issue_link_certificate(config_dir, f"npm_proxy_{host_id}", "NPM upstream")
    proxy_key, proxy_cert, _ = pkcs12.load_key_and_certificates(
        base64.b64decode(proxy["bundle"]), proxy["password"].encode("ascii")
    )
    assert proxy_key is not None and proxy_cert is not None
    server_pem = _listener_certificate(config_dir, host_id)
    return (
        device,
        sha256(proxy_cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
        npm_client_ca_upload(Path(device["trust_path"]).read_text(encoding="ascii")),
        {
            "certificate": proxy_cert.public_bytes(serialization.Encoding.PEM),
            "certificate_key": proxy_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        },
        npm_client_ca_upload(server_pem.decode("ascii"), server_trust=True),
    )
