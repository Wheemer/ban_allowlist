"""Remember device setup for the wizard, independently of access policy."""

from hashlib import sha256
from pathlib import Path

from .link_certificates import _publish_once


def npm_device_is_enrolled(
    config_dir: str, user_id: str, login_id: str, setup_id: str, verified: bool
) -> bool:
    """Remember a certificate-proven login without storing any credential."""
    directory = Path(config_dir) / ".storage" / "ip_ban_manager_npm_devices"
    digest = sha256(f"{user_id}:{login_id}:{setup_id}".encode()).hexdigest()
    marker = directory / digest
    if verified and not marker.is_file():
        directory.mkdir(mode=0o700, exist_ok=True)
        _publish_once(marker, b"verified\n")
    return marker.is_file()
