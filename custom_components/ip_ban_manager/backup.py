"""Manual backup import/export helpers for IP Ban Manager."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from homeassistant.components.http.ban import (
    ATTR_BANNED_AT,
    KEY_BAN_MANAGER,
    KEY_FAILED_LOGIN_ATTEMPTS,
    IpBan,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import dt as dt_util

from .ban_ops import (
    async_commit_ip_bans,
    ban_manager,
    dismiss_ban_notification_for_ips,
    ip_ban_chronological_key,
    ip_ban_file_payload,
    normalize_exact_bans,
)
from .const import (
    ALLOWED_REGION_ANYWHERE,
    ATTR_BANNED_IPS,
    CONF_ACTIVITY_HISTORY_HOURS,
    CONF_ALLOWED_REGION_COUNTRY,
    CONF_ALLOWED_REGION_MODE,
    CONF_ALLOWED_REGION_SUBDIVISION,
    CONF_ALLOWLIST_ENTRY_META,
    CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED,
    CONF_ALLOWLISTED_LOGINS_CAN_BAN,
    CONF_AUTO_BAN_ENABLED,
    CONF_BAN_NOTIFICATIONS_ENABLED,
    CONF_BLOCKED_NETWORK_ENTRY_META,
    CONF_BLOCKED_NETWORKS,
    CONF_BLOCKED_REQUEST_LOGGING_ENABLED,
    CONF_DEFAULT_DENY_ENABLED,
    CONF_GEOIP_ENABLED,
    CONF_IP_ADDRESSES,
    CONF_IPV6_LOCAL_DEFAULTS_MIGRATED,
    CONF_LOGIN_ATTEMPTS_THRESHOLD,
    CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION,
    CONF_NPM,
    CONF_REGIONAL_LOGIN_THRESHOLDS,
    CONF_SIDEBAR_PANEL_ENABLED,
    CONF_SILENCED_ALLOWLISTED_LOGIN_IPS,
    DOMAIN,
    SOURCE_IMPORT,
)
from .dns_allowlist import async_refresh_dns_allowlist
from .entry_helpers import (
    coerce_allowed_region_options,
    entry_activity_history_hours,
    entry_allowed_region_country,
    entry_allowed_region_mode,
    entry_allowed_region_subdivision,
    entry_allowlisted_login_notifications_enabled,
    entry_allowlisted_logins_can_ban,
    entry_auto_ban_enabled,
    entry_ban_notifications_enabled,
    entry_blocked_networks,
    entry_blocked_request_logging_enabled,
    entry_default_deny_enabled,
    entry_geoip_enabled,
    entry_ip_addresses,
    entry_login_threshold,
    entry_regional_login_thresholds,
    entry_sidebar_panel_enabled,
    normalize_activity_history_hours,
    normalize_login_attempts_threshold,
    normalize_regional_login_thresholds,
    parse_allowlist,
    update_entry_options,
)
from .entry_meta import (
    entry_allowlist_meta,
    entry_blocked_network_meta,
    merge_imported_meta,
)
from .file_store import (
    CONFIG_EXPORT_FILENAME,
    atomic_write_text,
    config_export_path,
    geoip_database_path,
    path_is_file,
)
from .geoip import (
    CONF_GEOIP_AUTO_UPDATE,
    async_prepare_geoip_reader,
    close_geoip_reader,
    geoip_reader,
)
from .network_policy import (
    apply_ban_settings,
    apply_blocked_networks,
    async_validate_panel_network_safety,
)
from .nginx_proxy_manager import (
    KEY_NPM_RUNTIME,
    KEY_NPM_SYNC_TASK,
    async_disable_npm,
    entry_npm_config,
    normalize_npm_url,
    schedule_npm_sync,
)
from .notifications import entry_silenced_allowlisted_login_ip_strings
from .panel import async_register_panel
from .region_rules import (
    entry_public_region_settings,
    legacy_public_region_settings,
    normalize_public_region_settings,
)
from .runtime_options import (
    CONF_CALLBACK_ROUTE_PROTECTION_ENABLED,
    entry_callback_route_protection_enabled,
)
from .storage_keys import KEY_ALLOWLIST, KEY_CONFIG_ENTRY

CONFIG_EXPORT_FORMAT_VERSION = 3
MAX_BACKUP_UPLOAD_BYTES = 1024 * 1024
_NPM_STRING_FIELDS = (
    "base_url",
    "identity",
    "token",
    "token_expires",
    "region_auth_secret",
)
_NPM_ID_FIELDS = ("proxy_host_id", "exact_match_host_id", "access_list_id")
_NPM_BOOL_FIELDS = ("enabled", "mirror_default_deny", "protect_all_domains")
_NPM_LIST_FIELDS = ("managed_host_ids",)
_NPM_BACKUP_FIELDS = (
    *_NPM_STRING_FIELDS,
    *_NPM_ID_FIELDS,
    *_NPM_BOOL_FIELDS,
    *_NPM_LIST_FIELDS,
)


def _npm_backup_config(entry: ConfigEntry) -> dict[str, object]:
    """Export persistent NPM settings, not cached hosts or runtime status."""
    config = entry_npm_config(entry)
    return {key: config[key] for key in _NPM_BACKUP_FIELDS if key in config}


def _npm_from_import(settings: dict[str, object]) -> dict[str, object] | None:
    """Validate NPM settings before any local or remote changes."""
    if CONF_NPM not in settings:
        return None
    raw = settings[CONF_NPM]
    if not isinstance(raw, dict) or set(raw) - set(_NPM_BACKUP_FIELDS):
        raise HomeAssistantError("Invalid NGINX Proxy Manager settings in backup.")
    if not raw:
        return {}
    config: dict[str, object] = {}
    for key in _NPM_STRING_FIELDS:
        value = raw.get(key, "")
        if not isinstance(value, str) or any(ord(char) < 32 for char in value):
            raise HomeAssistantError(f"Invalid NGINX Proxy Manager {key} in backup.")
        config[key] = value
    if config["region_auth_secret"] and not re.fullmatch(
        r"[A-Za-z0-9_-]{1,256}", str(config["region_auth_secret"])
    ):
        raise HomeAssistantError(
            "Invalid NGINX Proxy Manager region_auth_secret in backup."
        )
    if config["base_url"]:
        try:
            config["base_url"] = normalize_npm_url(config["base_url"])
            if urlsplit(str(config["base_url"])).port == 0:
                raise ValueError("Invalid port")
        except (HomeAssistantError, ValueError) as err:
            raise HomeAssistantError(
                "Invalid NGINX Proxy Manager URL in backup."
            ) from err
    for key in _NPM_ID_FIELDS:
        value = raw.get(key, 0)
        if type(value) is not int or value < 0:
            raise HomeAssistantError(f"Invalid NGINX Proxy Manager {key} in backup.")
        config[key] = value
    for key in _NPM_BOOL_FIELDS:
        config[key] = _bool_from_import(raw, key, False)
    managed_host_ids = raw.get("managed_host_ids", [])
    if (
        not isinstance(managed_host_ids, list)
        or any(type(value) is not int or value < 1 for value in managed_host_ids)
        or len(set(managed_host_ids)) != len(managed_host_ids)
    ):
        raise HomeAssistantError(
            "Invalid NGINX Proxy Manager managed_host_ids in backup."
        )
    config["managed_host_ids"] = managed_host_ids
    if bool(config["base_url"]) != bool(config["token"]):
        raise HomeAssistantError("NPM backups require both a URL and an API token.")
    if config["enabled"] and (not config["base_url"] or not config["proxy_host_id"]):
        raise HomeAssistantError(
            "Enabled NPM backups require a connection and proxy host."
        )
    return config


def _backup_yaml(payload: dict[str, object]) -> str:
    """Make credential handling explicit in both saved and downloaded files."""
    return (
        "# Private backup: may contain an NGINX Proxy Manager API token.\n"
        "# Store securely. Do not post this file in issues or public messages.\n"
        + yaml.safe_dump(payload, sort_keys=False)
    )


def config_export_payload(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, object]:
    """Return a stable manual export payload for IP Ban Manager."""
    manager = hass.http.app.get(KEY_BAN_MANAGER)
    return {
        "domain": DOMAIN,
        "format_version": CONFIG_EXPORT_FORMAT_VERSION,
        "exported_at": dt_util.utcnow().isoformat(),
        "settings": {
            **entry_public_region_settings(hass, entry),
            CONF_IP_ADDRESSES: entry_ip_addresses(entry),
            CONF_IPV6_LOCAL_DEFAULTS_MIGRATED: bool(
                entry.options.get(
                    CONF_IPV6_LOCAL_DEFAULTS_MIGRATED,
                    entry.data.get(CONF_IPV6_LOCAL_DEFAULTS_MIGRATED, False),
                )
            ),
            CONF_BLOCKED_NETWORKS: entry_blocked_networks(entry),
            CONF_ALLOWLIST_ENTRY_META: entry_allowlist_meta(entry),
            CONF_BLOCKED_NETWORK_ENTRY_META: entry_blocked_network_meta(entry),
            CONF_AUTO_BAN_ENABLED: entry_auto_ban_enabled(entry),
            CONF_ACTIVITY_HISTORY_HOURS: entry_activity_history_hours(entry),
            CONF_BAN_NOTIFICATIONS_ENABLED: entry_ban_notifications_enabled(entry),
            CONF_BLOCKED_REQUEST_LOGGING_ENABLED: (
                entry_blocked_request_logging_enabled(entry)
            ),
            CONF_CALLBACK_ROUTE_PROTECTION_ENABLED: (
                entry_callback_route_protection_enabled(entry)
            ),
            CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED: (
                entry_allowlisted_login_notifications_enabled(entry)
            ),
            CONF_ALLOWLISTED_LOGINS_CAN_BAN: entry_allowlisted_logins_can_ban(entry),
            CONF_DEFAULT_DENY_ENABLED: entry_default_deny_enabled(entry),
            CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION: entry.options.get(
                CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION
            )
            is True,
            CONF_ALLOWED_REGION_MODE: entry_allowed_region_mode(entry),
            CONF_ALLOWED_REGION_COUNTRY: entry_allowed_region_country(entry),
            CONF_ALLOWED_REGION_SUBDIVISION: entry_allowed_region_subdivision(entry),
            CONF_GEOIP_ENABLED: entry_geoip_enabled(entry),
            CONF_GEOIP_AUTO_UPDATE: entry.options.get(CONF_GEOIP_AUTO_UPDATE) is True,
            CONF_LOGIN_ATTEMPTS_THRESHOLD: entry_login_threshold(entry, hass),
            CONF_REGIONAL_LOGIN_THRESHOLDS: entry_regional_login_thresholds(entry),
            CONF_SIDEBAR_PANEL_ENABLED: entry_sidebar_panel_enabled(entry),
            CONF_SILENCED_ALLOWLISTED_LOGIN_IPS: (
                entry_silenced_allowlisted_login_ip_strings(entry)
            ),
            CONF_NPM: _npm_backup_config(entry),
        },
        ATTR_BANNED_IPS: ip_ban_file_payload(manager) if manager else {},
    }


async def async_export_config(hass: HomeAssistant) -> Path:
    """Export IP Ban Manager settings to a readable integration-owned file."""
    entry = hass.http.app[KEY_CONFIG_ENTRY]
    payload = config_export_payload(hass, entry)
    export_path = config_export_path(hass)
    content = _backup_yaml(payload)
    await hass.async_add_executor_job(atomic_write_text, str(export_path), content)
    return export_path


async def async_import_config(hass: HomeAssistant) -> Path:
    """Import IP Ban Manager settings from the on-disk backup file."""
    export_path = config_export_path(hass)

    def _read() -> str:
        if not export_path.is_file():
            raise HomeAssistantError(f"Backup file not found: {export_path}")
        return export_path.read_text(encoding="utf8")

    content = await hass.async_add_executor_job(_read)
    await async_import_config_from_yaml(hass, content)
    return export_path


def config_download_payload(hass: HomeAssistant) -> dict[str, str]:
    """Return the current settings as a browser downloadable YAML backup."""
    entry = hass.http.app[KEY_CONFIG_ENTRY]
    return {
        "filename": CONFIG_EXPORT_FILENAME,
        "content": _backup_yaml(config_export_payload(hass, entry)),
    }


def _bool_from_import(settings: dict[str, object], key: str, default: bool) -> bool:
    """Read a boolean import value without treating arbitrary strings as true."""
    if key not in settings:
        return default
    value = settings[key]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lower_value = value.lower()
        if lower_value in {"true", "yes", "on", "1"}:
            return True
        if lower_value in {"false", "no", "off", "0"}:
            return False
    raise HomeAssistantError(f"Invalid boolean value for {key}.")


def _list_from_import(settings: dict[str, object], key: str) -> list[str] | None:
    """Read an optional string list from an import settings object."""
    if key not in settings:
        return None
    value = settings[key]
    if value is None:
        return []
    if isinstance(value, str):
        return [
            line.strip()
            for line in value.replace(",", "\n").splitlines()
            if line.strip()
        ]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise HomeAssistantError(f"Invalid list value for {key}.")


def _parse_import_banned_at(value: object) -> datetime:
    """Parse an exported ban timestamp."""
    if not isinstance(value, str):
        raise HomeAssistantError("Invalid banned_at value in backup file.")
    try:
        banned_at = datetime.fromisoformat(value)
    except ValueError as err:
        raise HomeAssistantError("Invalid banned_at value in backup file.") from err
    if banned_at.tzinfo is None:
        banned_at = dt_util.as_utc(banned_at)
    return banned_at


def _imported_bans_from_payload(payload: object) -> list[IpBan]:
    """Return timestamp-preserving exact bans from an import payload."""
    if payload in (None, {}):
        return []

    bans: list[IpBan] = []
    try:
        if isinstance(payload, dict):
            for raw_ip, raw_detail in payload.items():
                remote_addr = ip_address(str(raw_ip).strip())
                banned_at = dt_util.utcnow()
                if isinstance(raw_detail, dict) and ATTR_BANNED_AT in raw_detail:
                    banned_at = _parse_import_banned_at(raw_detail[ATTR_BANNED_AT])
                bans.append(IpBan(remote_addr, banned_at))
            return bans

        if isinstance(payload, list):
            for raw_ip in payload:
                bans.append(IpBan(ip_address(str(raw_ip).split(" - ", 1)[0].strip())))
            return bans
    except ValueError as err:
        raise HomeAssistantError("Invalid IP address in banned_ips section.") from err

    raise HomeAssistantError("Invalid banned_ips section in backup file.")


async def async_restore_exact_bans(hass: HomeAssistant, bans: list[IpBan]) -> None:
    """Replace Home Assistant's exact ban list while preserving ban timestamps."""
    bans = list(normalize_exact_bans(hass, bans).values())
    manager = ban_manager(hass)
    existing_bans = manager.ip_bans_lookup
    removed_addrs = set(existing_bans) - {ban.ip_address for ban in bans}

    await async_commit_ip_bans(
        hass,
        manager,
        {
            ip_ban.ip_address: ip_ban
            for ip_ban in sorted(bans, key=ip_ban_chronological_key)
        },
    )

    failed_attempts = hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS]
    for remote_addr in removed_addrs | set(existing_bans):
        failed_attempts.pop(remote_addr, None)

    dismiss_ban_notification_for_ips(hass, removed_addrs)


async def async_import_config_from_yaml(hass: HomeAssistant, content: str) -> None:
    """Import IP Ban Manager settings from uploaded YAML backup content."""
    if len(content.encode("utf-8")) > MAX_BACKUP_UPLOAD_BYTES:
        raise HomeAssistantError("Backup file must be 1 MB or smaller.")
    try:
        payload = yaml.safe_load(content) or {}
    except yaml.YAMLError as err:
        raise HomeAssistantError("Backup file is not valid YAML.") from err

    if not isinstance(payload, dict):
        raise HomeAssistantError("Backup file must contain a YAML mapping.")
    await async_apply_config_backup_payload(hass, payload)


async def async_apply_config_backup_payload(
    hass: HomeAssistant, payload: dict[str, object]
) -> None:
    """Validate and apply an IP Ban Manager backup payload."""
    from .configuration_transaction import configuration_transaction

    async with configuration_transaction(hass):
        await _async_apply_config_backup_payload(hass, payload)


async def _async_apply_config_backup_payload(
    hass: HomeAssistant, payload: dict[str, object]
) -> None:
    """Apply a backup within the caller's rollback boundary."""
    if payload.get("domain") not in (None, DOMAIN):
        raise HomeAssistantError("Backup file is not for IP Ban Manager.")
    version = payload.get("format_version", 1)
    if type(version) is not int or version not in (1, 2, CONFIG_EXPORT_FORMAT_VERSION):
        raise HomeAssistantError("Unsupported IP Ban Manager backup format.")

    settings = payload.get("settings", {})
    if not isinstance(settings, dict):
        raise HomeAssistantError("Backup file settings must be a YAML mapping.")

    entry = hass.http.app[KEY_CONFIG_ENTRY]
    imported_npm = _npm_from_import(settings)
    from .config_flow import (
        BannedAllowlistedIPError,
        UnsafeAllowlistError,
        UnsafeBlockedNetworkError,
        _validate_ban_safety,
        _validate_blocked_networks,
        _validate_ip_addresses,
    )

    imported_allowlist = _list_from_import(settings, CONF_IP_ADDRESSES)
    imported_blocked_networks = _list_from_import(settings, CONF_BLOCKED_NETWORKS)
    imported_allowlist_meta = settings.get(CONF_ALLOWLIST_ENTRY_META)
    imported_blocked_meta = settings.get(CONF_BLOCKED_NETWORK_ENTRY_META)
    if imported_allowlist_meta is not None and not isinstance(
        imported_allowlist_meta, dict
    ):
        raise HomeAssistantError(
            "Backup file allowlist metadata must be a YAML mapping."
        )
    if imported_blocked_meta is not None and not isinstance(
        imported_blocked_meta, dict
    ):
        raise HomeAssistantError(
            "Backup file blocked-network metadata must be a YAML mapping."
        )
    imported_silenced_ips = _list_from_import(
        settings, CONF_SILENCED_ALLOWLISTED_LOGIN_IPS
    )

    try:
        allowlist = (
            _validate_ip_addresses(imported_allowlist)
            if imported_allowlist is not None
            else entry_ip_addresses(entry)
        )
        blocked_networks = (
            _validate_blocked_networks(imported_blocked_networks)
            if imported_blocked_networks is not None
            else entry_blocked_networks(entry)
        )
    except UnsafeAllowlistError as err:
        raise HomeAssistantError(
            "Backup file allowlist cannot allow every address."
        ) from err
    except UnsafeBlockedNetworkError as err:
        raise HomeAssistantError(
            "Backup file blocked networks cannot block every address."
        ) from err
    except ValueError as err:
        raise HomeAssistantError(
            "Backup file contains an invalid allowlist or blocked network entry."
        ) from err
    try:
        silenced_ips = (
            [str(ip_address(value)) for value in imported_silenced_ips]
            if imported_silenced_ips is not None
            else entry_silenced_allowlisted_login_ip_strings(entry)
        )
    except ValueError as err:
        raise HomeAssistantError(
            "Invalid IP address in silenced allowlisted login notifications."
        ) from err

    auto_ban_enabled = _bool_from_import(
        settings, CONF_AUTO_BAN_ENABLED, entry_auto_ban_enabled(entry)
    )
    ban_notifications_enabled = _bool_from_import(
        settings,
        CONF_BAN_NOTIFICATIONS_ENABLED,
        entry_ban_notifications_enabled(entry),
    )
    activity_history_hours = normalize_activity_history_hours(
        settings.get(CONF_ACTIVITY_HISTORY_HOURS, entry_activity_history_hours(entry))
    )
    ipv6_defaults_migrated = _bool_from_import(
        settings, CONF_IPV6_LOCAL_DEFAULTS_MIGRATED, False
    ) or bool(
        entry.options.get(
            CONF_IPV6_LOCAL_DEFAULTS_MIGRATED,
            entry.data.get(CONF_IPV6_LOCAL_DEFAULTS_MIGRATED, False),
        )
    )
    blocked_request_logging_enabled = _bool_from_import(
        settings,
        CONF_BLOCKED_REQUEST_LOGGING_ENABLED,
        entry_blocked_request_logging_enabled(entry),
    )
    callback_route_protection_enabled = _bool_from_import(
        settings,
        CONF_CALLBACK_ROUTE_PROTECTION_ENABLED,
        entry_callback_route_protection_enabled(entry),
    )
    allowlisted_login_notifications_enabled = _bool_from_import(
        settings,
        CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED,
        entry_allowlisted_login_notifications_enabled(entry),
    )
    allowlisted_logins_can_ban = _bool_from_import(
        settings,
        CONF_ALLOWLISTED_LOGINS_CAN_BAN,
        entry_allowlisted_logins_can_ban(entry),
    )
    default_deny_enabled = _bool_from_import(
        settings, CONF_DEFAULT_DENY_ENABLED, entry_default_deny_enabled(entry)
    )
    allowed_region_options = coerce_allowed_region_options(
        {
            CONF_ALLOWED_REGION_MODE: settings.get(
                CONF_ALLOWED_REGION_MODE, entry_allowed_region_mode(entry)
            ),
            CONF_ALLOWED_REGION_COUNTRY: settings.get(
                CONF_ALLOWED_REGION_COUNTRY, entry_allowed_region_country(entry)
            ),
            CONF_ALLOWED_REGION_SUBDIVISION: settings.get(
                CONF_ALLOWED_REGION_SUBDIVISION,
                entry_allowed_region_subdivision(entry),
            ),
        }
    )
    geoip_enabled = _bool_from_import(
        settings, CONF_GEOIP_ENABLED, entry_geoip_enabled(entry)
    )
    geoip_auto_update = _bool_from_import(
        settings,
        CONF_GEOIP_AUTO_UPDATE,
        entry.options.get(CONF_GEOIP_AUTO_UPDATE) is True,
    )
    if allowed_region_options[CONF_ALLOWED_REGION_MODE] != ALLOWED_REGION_ANYWHERE:
        geoip_enabled = True
    sidebar_panel_enabled = _bool_from_import(
        settings, CONF_SIDEBAR_PANEL_ENABLED, entry_sidebar_panel_enabled(entry)
    )
    try:
        login_attempts_threshold = normalize_login_attempts_threshold(
            settings.get(
                CONF_LOGIN_ATTEMPTS_THRESHOLD,
                entry_login_threshold(entry, hass),
            )
        )
    except (TypeError, ValueError) as err:
        raise HomeAssistantError(
            "Backup file login attempts threshold must be a number."
        ) from err
    regional_login_thresholds = normalize_regional_login_thresholds(
        settings.get(
            CONF_REGIONAL_LOGIN_THRESHOLDS,
            entry_regional_login_thresholds(entry),
        )
    )
    if regional_login_thresholds:
        geoip_enabled = True

    if (
        version == CONFIG_EXPORT_FORMAT_VERSION
        or "public_region_rules" in settings
        or "public_region_enabled" in settings
    ):
        if (
            "public_region_rules" not in settings
            or "public_region_enabled" not in settings
        ):
            raise HomeAssistantError(
                "Backup must include both public region rules and their enabled state."
            )
        region_settings = normalize_public_region_settings(
            settings["public_region_enabled"], settings["public_region_rules"]
        )
    elif any(key in settings for key in allowed_region_options):
        region_settings = legacy_public_region_settings(
            allowed_region_options[CONF_ALLOWED_REGION_MODE],
            allowed_region_options[CONF_ALLOWED_REGION_COUNTRY],
            allowed_region_options[CONF_ALLOWED_REGION_SUBDIVISION],
            regional_login_thresholds,
            login_attempts_threshold,
        )
    else:
        region_settings = entry_public_region_settings(hass, entry)
    if region_settings["public_region_enabled"]:
        geoip_enabled = True
        await async_prepare_geoip_reader(hass)
        if geoip_reader(hass) is None:
            raise HomeAssistantError(
                "Download a working GeoIP database before restoring an enabled Public Region Lock."
            )

    imported_bans = (
        _imported_bans_from_payload(payload[ATTR_BANNED_IPS])
        if ATTR_BANNED_IPS in payload
        else None
    )
    if imported_bans is not None:
        imported_bans = list(normalize_exact_bans(hass, imported_bans).values())
        try:
            _validate_ban_safety(
                allowlist, [str(ban.ip_address) for ban in imported_bans]
            )
        except BannedAllowlistedIPError as err:
            raise HomeAssistantError(
                "Backup file contains an IP that is both allowed and banned."
            ) from err
    await async_validate_panel_network_safety(
        hass, allowlist, blocked_networks, default_deny_enabled
    )

    if imported_allowlist is not None:
        allowlist_meta = merge_imported_meta(
            {},
            allowlist,
            imported_allowlist_meta,
            source=SOURCE_IMPORT,
        )
    else:
        allowlist_meta = {
            network: entry_allowlist_meta(entry)[network]
            for network in allowlist
            if network in entry_allowlist_meta(entry)
        }

    if imported_blocked_networks is not None:
        blocked_meta = merge_imported_meta(
            {},
            blocked_networks,
            imported_blocked_meta,
            source=SOURCE_IMPORT,
        )
    else:
        blocked_meta = {
            network: entry_blocked_network_meta(entry)[network]
            for network in blocked_networks
            if network in entry_blocked_network_meta(entry)
        }

    # Stop queued writes before changing the connection or removing remote rules.
    task = hass.data.pop(KEY_NPM_SYNC_TASK, None)
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    npm_updates: dict[str, object] = {}
    if imported_npm is not None:
        current_npm = entry_npm_config(entry)
        same_host = all(
            imported_npm.get(key) == current_npm.get(key)
            for key in ("base_url", "proxy_host_id")
        )
        same_connection = all(
            imported_npm.get(key) == current_npm.get(key)
            for key in ("base_url", "identity")
        )
        # Re-importing an old backup must not replace a renewed live token.
        if same_connection and current_npm.get("token"):
            for key in ("token", "token_expires"):
                if key in current_npm:
                    imported_npm[key] = current_npm[key]
        if current_npm.get("enabled") and (
            not imported_npm.get("enabled") or not same_host
        ):
            await async_disable_npm(hass)
            # Cleanup may renew the token; keep it when restoring the same one.
            if same_connection:
                refreshed = entry_npm_config(entry)
                for key in ("token", "token_expires"):
                    if key in refreshed:
                        imported_npm[key] = refreshed[key]
            if same_host:
                imported_npm["access_list_id"] = 0
        if same_host and current_npm.get("hosts"):
            imported_npm["hosts"] = current_npm["hosts"]
        if same_host and current_npm.get("client_certificate_exception"):
            imported_npm["client_certificate_exception"] = current_npm[
                "client_certificate_exception"
            ]
        npm_updates[CONF_NPM] = imported_npm
        from .nginx_proxy_manager import _clear_sync_failure

        _clear_sync_failure(hass)
        hass.data.pop(KEY_NPM_RUNTIME, None)

    updated_entry = update_entry_options(
        hass,
        **{
            CONF_IP_ADDRESSES: allowlist,
            CONF_IPV6_LOCAL_DEFAULTS_MIGRATED: ipv6_defaults_migrated,
            CONF_BLOCKED_NETWORKS: blocked_networks,
            CONF_ALLOWLIST_ENTRY_META: allowlist_meta,
            CONF_BLOCKED_NETWORK_ENTRY_META: blocked_meta,
            CONF_AUTO_BAN_ENABLED: auto_ban_enabled,
            CONF_ACTIVITY_HISTORY_HOURS: activity_history_hours,
            CONF_BAN_NOTIFICATIONS_ENABLED: ban_notifications_enabled,
            CONF_BLOCKED_REQUEST_LOGGING_ENABLED: blocked_request_logging_enabled,
            CONF_CALLBACK_ROUTE_PROTECTION_ENABLED: callback_route_protection_enabled,
            CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED: (
                allowlisted_login_notifications_enabled
            ),
            CONF_ALLOWLISTED_LOGINS_CAN_BAN: allowlisted_logins_can_ban,
            CONF_DEFAULT_DENY_ENABLED: default_deny_enabled,
            CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION: _bool_from_import(
                settings,
                CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION,
                entry.options.get(CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION) is True,
            ),
            **allowed_region_options,
            **region_settings,
            CONF_GEOIP_ENABLED: geoip_enabled,
            CONF_GEOIP_AUTO_UPDATE: geoip_auto_update,
            CONF_LOGIN_ATTEMPTS_THRESHOLD: login_attempts_threshold,
            CONF_REGIONAL_LOGIN_THRESHOLDS: regional_login_thresholds,
            CONF_SIDEBAR_PANEL_ENABLED: sidebar_panel_enabled,
            CONF_SILENCED_ALLOWLISTED_LOGIN_IPS: silenced_ips,
            **npm_updates,
        },
    )
    hass.http.app[KEY_ALLOWLIST] = parse_allowlist(allowlist)
    await async_refresh_dns_allowlist(hass)
    apply_ban_settings(hass, updated_entry)
    apply_blocked_networks(hass, updated_entry)
    geoip_database_present = await hass.async_add_executor_job(
        path_is_file, geoip_database_path(hass)
    )
    if geoip_enabled and geoip_database_present:
        await async_prepare_geoip_reader(hass)
    elif not geoip_enabled:
        close_geoip_reader(hass)
    await async_register_panel(hass, sidebar_enabled=sidebar_panel_enabled)
    if imported_bans is not None:
        from .live_settings import async_commit_settings

        await async_commit_settings(hass, updated_entry)
        await async_restore_exact_bans(hass, imported_bans)
    schedule_npm_sync(hass, reset_retry=True)
