"""Private, recoverable NPM device downloads."""

import json
from hashlib import sha256
from pathlib import Path

from .link_certificates import _publish_once


def npm_enrollment_record(
    config_dir: str,
    host_id: int,
    user_id: str,
    enrollment_id: str,
    credential: dict[str, str] | None = None,
) -> dict[str, str] | None:
    """Read or create a private record for this browser and admin."""
    directory = Path(config_dir) / ".storage" / "ip_ban_manager_npm_enrollments"
    digest = sha256(f"{host_id}:{user_id}:{enrollment_id}".encode()).hexdigest()
    target = directory / f"{digest}.json"
    if credential is not None:
        directory.mkdir(mode=0o700, exist_ok=True)
        record = {
            key: credential[key]
            for key in ("bundle", "password", "probe_path")
            if key in credential
        }
        _publish_once(target, json.dumps(record).encode("utf-8"))
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
