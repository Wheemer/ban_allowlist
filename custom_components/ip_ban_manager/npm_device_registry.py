"""Public metadata and display names for enrolled NPM device certificates."""

import base64
import json
import os
import re
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock

from cryptography.hazmat.primitives.serialization import pkcs12

NPM_DEVICE_SERIAL = "X-IPBM-Device-Serial"
NPM_DEVICE_EXPIRY = "X-IPBM-Device-Expiry"
_INVENTORY_WRITE_LOCK = Lock()
_COMPANION_DEVICE = re.compile(
    r"\bHome Assistant/[\w.\-]+ \(((?:Android|iOS|iPadOS) [\d.]+); ([^()\r\n;]{1,64})\)"
)


def _inventory_dir(config_dir: str, setup_id: str) -> Path:
    return (
        Path(config_dir)
        / ".storage"
        / ("ip_ban_manager_npm_inventory_" + sha256(setup_id.encode()).hexdigest())
    )


def npm_device_inventory(config_dir: str, setup_id: str) -> list[dict[str, str]]:
    """Read non-secret device metadata for the current NPM setup."""
    rows = []
    for item in _inventory_dir(config_dir, setup_id).glob("*.json"):
        try:
            row = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(row, dict):
            rows.append(row)
    return sorted(rows, key=lambda row: row.get("last_seen", ""), reverse=True)


def record_npm_device(
    config_dir: str,
    setup_id: str,
    label: str,
    *,
    download: dict[str, str] | None = None,
    serial: str = "",
    expires: str = "",
    agent: str = "",
    remote: str = "",
) -> None:
    """Record issuance or certificate-proven use; do not save any key material."""
    if download:
        _, cert, _ = pkcs12.load_key_and_certificates(
            base64.b64decode(download["bundle"]), download["password"].encode("ascii")
        )
        if cert is None:
            return
        serial = format(cert.serial_number, "x")
        expiration = cert.not_valid_after_utc.isoformat()
    else:
        try:
            expiration = (
                datetime.strptime(expires, "%b %d %H:%M:%S %Y GMT")
                .replace(tzinfo=UTC)
                .isoformat()
            )
        except ValueError:
            return
    serial = serial.lower().lstrip("0")
    if not re.fullmatch(r"[0-9a-f]{1,40}", serial):
        return
    directory = _inventory_dir(config_dir, setup_id)
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / f"{serial}.json"
    with _INVENTORY_WRITE_LOCK:
        row = _read_record(target)
        if download and row:
            return
        row.update(
            label=row.get("label") or label[:64],
            serial=serial,
            expires=expiration,
            last_seen="" if download else datetime.now(UTC).isoformat(),
        )
        if not download:
            if device := _COMPANION_DEVICE.search(agent):
                row.update(platform=device[1], model=device[2].strip())
            try:
                row["last_ip"] = str(ip_address(remote))
            except ValueError:
                row.pop("last_ip", None)
        _write_record(target, row)


def rename_npm_device(config_dir: str, setup_id: str, serial: str, label: str) -> bool:
    """Rename an existing device without changing its certificate or policy."""
    if not re.fullmatch(r"[0-9a-f]{1,40}", serial):
        return False
    target = _inventory_dir(config_dir, setup_id) / f"{serial}.json"
    with _INVENTORY_WRITE_LOCK:
        row = _read_record(target)
        if row.get("serial") != serial:
            return False
        row["display_name"] = label
        _write_record(target, row)
        return True


def _read_record(path: Path) -> dict[str, str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _write_record(target: Path, row: dict[str, str]) -> None:
    with NamedTemporaryFile(dir=target.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(json.dumps(row).encode("utf-8"))
            file.flush()
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
