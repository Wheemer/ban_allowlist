"""Prepare device credentials for Home Assistant Link's native TLS check."""

import base64
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from homeassistant.core import HomeAssistant, callback


@callback
def link_certificate_setup_available(hass: HomeAssistant) -> bool:
    """Require native client certificate support and enabled Link remote access."""
    if "cloud" not in hass.config.components or not hasattr(
        type(hass.http), "remote_ssl_peer_certificate"
    ):
        return False
    from homeassistant.components import cloud

    if not cloud.async_active_subscription(hass):
        return False
    try:
        return bool(cloud.async_remote_ui_url(hass))
    except cloud.CloudNotAvailable:
        return False


def _publish_once(path: Path, contents: bytes) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(contents)
            file.flush()
            os.fsync(file.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass
        finally:
            temporary.unlink()


def issue_link_certificate(
    config_dir: str,
    namespace: str = "link",
    label: str = "Home Assistant Link",
) -> dict[str, str]:
    """Create a dedicated CA once and issue a unique device key on demand."""
    directory = (
        Path(config_dir) / ".storage" / f"ip_ban_manager_{namespace}_certificates"
    )
    directory.parent.mkdir(mode=0o700, exist_ok=True)
    directory.mkdir(mode=0o700, exist_ok=True)
    identity = directory / "issuer.pem"
    trust = directory / "client-ca.pem"
    now = datetime.now(UTC)
    if not identity.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    (
                        "IP Ban Manager Link CA"
                        if namespace == "link"
                        else f"IP Ban Manager {label} CA"
                    ),
                )
            ]
        )
        ca = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        _publish_once(
            identity,
            ca.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
    raw = identity.read_bytes()
    ca = x509.load_pem_x509_certificate(raw)
    loaded_key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(loaded_key, rsa.RSAPrivateKey):
        raise ValueError("The existing certificate authority must use an RSA key.")
    key = loaded_key
    trust_pem = ca.public_bytes(serialization.Encoding.PEM)
    _publish_once(trust, trust_pem)
    if trust.read_bytes() != trust_pem or key.public_key() != ca.public_key():
        raise ValueError("The existing Link certificate files do not match.")
    expires = min(now + timedelta(days=365), ca.not_valid_after_utc)
    if expires <= now:
        raise ValueError("The Link certificate authority has expired.")
    device_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    device = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{label} device")])
        )
        .issuer_name(ca.subject)
        .public_key(device_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(expires)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    password = secrets.token_urlsafe(18)
    bundle = pkcs12.serialize_key_and_certificates(
        label.encode("ascii"),
        device_key,
        device,
        [ca],
        serialization.BestAvailableEncryption(password.encode("ascii")),
    )
    return {
        "trust_path": str(trust),
        "password": password,
        "bundle": base64.b64encode(bundle).decode("ascii"),
    }
