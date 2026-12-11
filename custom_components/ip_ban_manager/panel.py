"""Bundled panel registration and payload helpers."""

from __future__ import annotations

import asyncio
import importlib
from ipaddress import ip_address
from pathlib import Path
from time import monotonic

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.http import current_request

from .activity import (
    KEY_ACTIVITY_HISTORY_ERROR,
    MAX_ACTIVITY_EVENTS,
    MAX_ACTIVITY_HISTORY_DISPLAY_EVENTS,
    group_activity,
    history_activity,
    merge_activity,
    without_allowlisted_activity,
    without_disallowed_activity,
    without_policy_denied_activity,
)
from .ban_lookup import (
    _current_request_has_verified_link_certificate,
    _is_allowed,
    _normalize_remote_addr,
)
from .const import (
    ALLOWED_REGION_ANYWHERE,
    ATTR_BACKUP,
    ATTR_LAST_EXPORT,
    CONF_ACTIVITY_HISTORY_HOURS,
    CONF_ALLOWED_REGION_COUNTRY,
    CONF_ALLOWED_REGION_MODE,
    CONF_ALLOWED_REGION_SUBDIVISION,
    CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED,
    CONF_ALLOWLISTED_LOGINS_CAN_BAN,
    CONF_AUTO_BAN_ENABLED,
    CONF_BAN_NOTIFICATIONS_ENABLED,
    CONF_BLOCKED_NETWORKS,
    CONF_BLOCKED_REQUEST_LOGGING_ENABLED,
    CONF_DEFAULT_DENY_ENABLED,
    CONF_GEOIP_ENABLED,
    CONF_IP_ADDRESSES,
    CONF_LOGIN_ATTEMPTS_THRESHOLD,
    CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION,
    CONF_REGIONAL_LOGIN_THRESHOLDS,
    CONF_SIDEBAR_PANEL_ENABLED,
    CONF_SILENCED_ALLOWLISTED_LOGIN_IPS,
    DOMAIN,
)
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
    format_network_entries,
)
from .file_store import (
    config_export_path,
    file_updated,
    geoip_database_path,
    ha_config_relative_path,
    path_is_file,
)
from .geoip import (
    CONF_GEOIP_AUTO_UPDATE,
    async_local_geoip_region,
    async_prepare_geoip_reader,
    close_geoip_reader,
    geoip_location_for_ip,
    geoip_reader,
    geoip_regions_allow_ip,
    geoip_status,
)
from .i18n import async_load_panel_translations, async_normalize_language
from .legacy_migration import ENTRY_TITLE
from .link_certificates import link_certificate_setup_available
from .network_policy import (
    apply_ban_settings,
    apply_blocked_networks,
    async_validate_panel_network_safety,
    current_allowlist_strings,
    current_blocked_network_strings,
)
from .nginx_proxy_manager import (
    async_detect_npm_addon,
    async_npm_activity,
    entry_npm_config,
    npm_disabled_device_serials,
    npm_panel_status,
    schedule_npm_sync,
)
from .notifications import (
    NOTIFICATION_ICON_URL,
    entry_silenced_allowlisted_login_ip_strings,
    silence_allowlisted_login_notifications,
    unsilence_allowlisted_login_notifications,
)
from .npm_device_registry import npm_device_inventory
from .npm_mtls import npm_request_has_verified_client
from .panel_assets import async_integration_version, async_panel_js_url
from .region_rules import entry_public_region_settings, normalize_public_region_settings
from .runtime_options import (
    CONF_CALLBACK_ROUTE_PROTECTION_ENABLED,
    entry_callback_route_protection_enabled,
)
from .status import async_current_status
from .storage_keys import (
    KEY_ALLOWLIST,
    KEY_CONFIG_ENTRY,
    KEY_INTERNAL_BYPASS_NETWORKS,
    KEY_PANEL_MODULE_URL,
    KEY_PANEL_REGISTERED,
    KEY_PANEL_SIDEBAR_ENABLED,
    KEY_STATIC_PATH_REGISTERED,
)

_ACTIVITY_LOCATION_CACHE_KEY = "ip_ban_manager_activity_location_cache"
_ACTIVITY_LOCATION_CACHE_TTL = 3600.0
_ACTIVITY_LOCATION_CACHE_MAX_ENTRIES = 1024


def _activity_locations_sync(
    hass: HomeAssistant, addresses: list[str]
) -> dict[str, str | None]:
    """Look up activity locations in the local GeoIP reader."""
    locations: dict[str, str | None] = {}
    for address in addresses:
        try:
            locations[address] = geoip_location_for_ip(hass, ip_address(address))
        except ValueError:
            continue
    return locations


async def _async_activity_locations(
    hass: HomeAssistant, events: list[dict[str, object]]
) -> dict[str, str | None]:
    """Return cached activity locations without blocking the event loop."""
    now = monotonic()
    cache = hass.data.setdefault(_ACTIVITY_LOCATION_CACHE_KEY, {})
    locations: dict[str, str | None] = {}
    missing: list[str] = []
    for event in events:
        address = str(event.get("ip") or "")
        if not address or address in locations:
            continue
        cached = cache.get(address)
        if isinstance(cached, tuple) and now - cached[0] < _ACTIVITY_LOCATION_CACHE_TTL:
            locations[address] = cached[1]
        else:
            missing.append(address)
    if missing:
        fresh = await hass.async_add_executor_job(
            _activity_locations_sync, hass, missing
        )
        for address, location in fresh.items():
            if (
                address not in cache
                and len(cache) >= _ACTIVITY_LOCATION_CACHE_MAX_ENTRIES
            ):
                cache.pop(next(iter(cache)), None)
            cache[address] = (now, location)
            locations[address] = location
    return locations


async def async_panel_payload(
    hass: HomeAssistant,
    entry: ConfigEntry,
    *,
    language: str | None = None,
    initial: bool = False,
) -> dict[str, object]:
    """Return the complete JSON payload used by the bundled panel."""
    resolved_language = await async_normalize_language(hass, language)
    translations = await async_load_panel_translations(hass, resolved_language)
    backup_status = await hass.async_add_executor_job(_backup_status, hass)
    geoip = await hass.async_add_executor_job(geoip_status, hass, entry)
    geoip["local_region"] = None
    npm_activity = []
    npm = npm_panel_status(hass, entry)
    certificates = npm.get("client_certificates")
    if isinstance(certificates, dict) and isinstance(
        setup_id := certificates.get("listener_probe"), str
    ):
        devices = await hass.async_add_executor_job(
            npm_device_inventory, hass.config.config_dir, setup_id
        )
        disabled = npm_disabled_device_serials(entry_npm_config(entry))
        npm["enrolled_devices"] = [
            {**device, "exception_enabled": device["serial"] not in disabled}
            for device in devices
            if "serial" in device
        ]
    npm_discovery: dict[str, object] = {"addon_detected": False}
    if not initial:
        results = await asyncio.gather(
            async_local_geoip_region(hass),
            asyncio.wait_for(async_npm_activity(hass, entry), 3),
            asyncio.wait_for(async_detect_npm_addon(hass), 2),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, BaseException) and not isinstance(
                result, (HomeAssistantError, TimeoutError)
            ):
                raise result
        if not isinstance(results[0], BaseException):
            geoip["local_region"] = results[0]
        if isinstance(results[1], list):
            npm_activity = results[1]
        if isinstance(results[2], dict):
            npm_discovery = results[2]
    activity = merge_activity(hass, npm_activity, summarize=False)
    activity_history = history_activity(hass, summarize=False)
    include_blocked_activity = entry_blocked_request_logging_enabled(entry)
    allowlist_networks = hass.http.app.get(
        KEY_ALLOWLIST, parse_allowlist(entry_ip_addresses(entry))
    )
    activity = without_allowlisted_activity(activity, allowlist_networks)
    activity_history = without_allowlisted_activity(
        activity_history, allowlist_networks
    )
    activity = without_policy_denied_activity(
        activity, include_blocked=include_blocked_activity
    )
    activity_history = without_policy_denied_activity(
        activity_history, include_blocked=include_blocked_activity
    )

    def filter_activity() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        return (
            group_activity(
                without_disallowed_activity(
                    hass, entry, activity, include_blocked=include_blocked_activity
                )
            )[:MAX_ACTIVITY_EVENTS],
            group_activity(
                without_disallowed_activity(
                    hass,
                    entry,
                    activity_history,
                    include_blocked=include_blocked_activity,
                )
            )[:MAX_ACTIVITY_HISTORY_DISPLAY_EVENTS],
        )

    activity, activity_history = await hass.async_add_executor_job(filter_activity)
    locations = (
        {}
        if initial
        else await _async_activity_locations(hass, [*activity, *activity_history])
    )
    for event in [*activity, *activity_history]:
        if location := locations.get(str(event.get("ip") or "")):
            event["location"] = location
    version = await async_integration_version(hass)
    return {
        "ok": True,
        "enrichment_pending": initial,
        "activity_history_error": hass.data.get(KEY_ACTIVITY_HISTORY_ERROR),
        "version": version,
        "language": resolved_language,
        "translations": translations,
        "status": await async_current_status(hass),
        "settings": {
            **entry_public_region_settings(hass, entry),
            CONF_IP_ADDRESSES: entry_ip_addresses(entry),
            CONF_BLOCKED_NETWORKS: entry_blocked_networks(entry),
            "allowlist_entries": format_network_entries(
                entry_ip_addresses(entry), entry_allowlist_meta(entry)
            ),
            "blocked_network_entries": format_network_entries(
                entry_blocked_networks(entry), entry_blocked_network_meta(entry)
            ),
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
            "nabu_casa_mtls_supported": link_certificate_setup_available(hass),
            CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION: entry.options.get(
                CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION
            )
            is True,
            CONF_ALLOWED_REGION_MODE: entry_allowed_region_mode(entry),
            CONF_ALLOWED_REGION_COUNTRY: entry_allowed_region_country(entry),
            CONF_ALLOWED_REGION_SUBDIVISION: entry_allowed_region_subdivision(entry),
            CONF_LOGIN_ATTEMPTS_THRESHOLD: entry_login_threshold(entry, hass),
            CONF_REGIONAL_LOGIN_THRESHOLDS: entry_regional_login_thresholds(entry),
            CONF_SIDEBAR_PANEL_ENABLED: entry_sidebar_panel_enabled(entry),
            CONF_GEOIP_ENABLED: entry_geoip_enabled(entry),
            CONF_GEOIP_AUTO_UPDATE: entry.options.get(CONF_GEOIP_AUTO_UPDATE) is True,
            CONF_SILENCED_ALLOWLISTED_LOGIN_IPS: (
                entry_silenced_allowlisted_login_ip_strings(entry)
            ),
        },
        "geoip": geoip,
        "nginx_proxy_manager": {
            **npm,
            **npm_discovery,
        },
        "activity": activity,
        "activity_history": activity_history,
        ATTR_BACKUP: backup_status,
    }


def _backup_status(hass: HomeAssistant) -> dict[str, object]:
    """Return on-disk export file status for the bundled panel."""
    export_path = config_export_path(hass)
    return {
        "path": ha_config_relative_path(export_path),
        "exists": export_path.is_file(),
        ATTR_LAST_EXPORT: file_updated(export_path),
    }


def coerce_panel_boolean(value: object) -> bool:
    """Parse booleans sent by the bundled panel."""
    return cv.boolean(value)


def _config_entry(hass: HomeAssistant) -> ConfigEntry:
    """Return the active config entry, tolerating a prior AppKey hot reload."""
    entry = hass.http.app.get(KEY_CONFIG_ENTRY)
    if isinstance(entry, ConfigEntry):
        return entry

    for key, value in hass.http.app.items():
        if "ip_ban_manager_config_entry" in repr(key) and isinstance(
            value, ConfigEntry
        ):
            hass.http.app[KEY_CONFIG_ENTRY] = value
            return value

    raise KeyError(KEY_CONFIG_ENTRY)


async def async_panel_set_options(
    hass: HomeAssistant, options: object, *, client_address: str | None = None
) -> None:
    """Persist and apply panel-managed booleans and threshold."""
    from .configuration_transaction import configuration_transaction

    async with configuration_transaction(hass):
        await _async_panel_set_options(hass, options, client_address=client_address)


async def _async_panel_set_options(
    hass: HomeAssistant, options: object, *, client_address: str | None = None
) -> None:
    """Apply validated options within the caller's rollback boundary."""
    if not isinstance(options, dict):
        raise HomeAssistantError("Options must be a JSON object.")

    npm_enabled = options.get("npm_edge_protection_enabled")
    npm_protect_all = options.get("npm_protect_all_domains")
    entry = _config_entry(hass)
    region_settings = entry_public_region_settings(hass, entry)
    region_changed = (
        "public_region_enabled" in options or "public_region_rules" in options
    )
    if region_changed:
        previous_regions = region_settings
        region_settings = normalize_public_region_settings(
            options.get(
                "public_region_enabled", region_settings["public_region_enabled"]
            ),
            options.get("public_region_rules", region_settings["public_region_rules"]),
        )
        if (
            region_settings["public_region_enabled"]
            and region_settings != previous_regions
            and options.get("confirmed") is not True
        ):
            raise HomeAssistantError("Confirm the Public Region Lock change first.")
    current_options = {
        CONF_ACTIVITY_HISTORY_HOURS: entry_activity_history_hours(entry),
        CONF_AUTO_BAN_ENABLED: entry_auto_ban_enabled(entry),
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
    }
    for key in (
        CONF_AUTO_BAN_ENABLED,
        CONF_BAN_NOTIFICATIONS_ENABLED,
        CONF_BLOCKED_REQUEST_LOGGING_ENABLED,
        CONF_CALLBACK_ROUTE_PROTECTION_ENABLED,
        CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED,
        CONF_ALLOWLISTED_LOGINS_CAN_BAN,
        CONF_DEFAULT_DENY_ENABLED,
        CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION,
        CONF_GEOIP_ENABLED,
        CONF_GEOIP_AUTO_UPDATE,
        CONF_SIDEBAR_PANEL_ENABLED,
    ):
        if key in options:
            current_options[key] = coerce_panel_boolean(options[key])

    if CONF_ACTIVITY_HISTORY_HOURS in options:
        current_options[CONF_ACTIVITY_HISTORY_HOURS] = normalize_activity_history_hours(
            options[CONF_ACTIVITY_HISTORY_HOURS]
        )
    if CONF_LOGIN_ATTEMPTS_THRESHOLD in options:
        current_options[CONF_LOGIN_ATTEMPTS_THRESHOLD] = (
            normalize_login_attempts_threshold(options[CONF_LOGIN_ATTEMPTS_THRESHOLD])
        )
        if current_options[CONF_LOGIN_ATTEMPTS_THRESHOLD] != int(
            options[CONF_LOGIN_ATTEMPTS_THRESHOLD]
        ):
            raise HomeAssistantError(
                "Login attempts threshold must be between 0 and 100."
            )
    if CONF_REGIONAL_LOGIN_THRESHOLDS in options:
        current_options[CONF_REGIONAL_LOGIN_THRESHOLDS] = (
            normalize_regional_login_thresholds(options[CONF_REGIONAL_LOGIN_THRESHOLDS])
        )
        if any(
            normalize_login_attempts_threshold(value) != int(value)
            for value in (options[CONF_REGIONAL_LOGIN_THRESHOLDS] or {}).values()
        ):
            raise HomeAssistantError(
                "Regional login thresholds must be between 0 and 100."
            )
    current_options.update(
        coerce_allowed_region_options(
            {
                CONF_ALLOWED_REGION_MODE: current_options[CONF_ALLOWED_REGION_MODE],
                CONF_ALLOWED_REGION_COUNTRY: current_options[
                    CONF_ALLOWED_REGION_COUNTRY
                ],
                CONF_ALLOWED_REGION_SUBDIVISION: current_options[
                    CONF_ALLOWED_REGION_SUBDIVISION
                ],
                **{
                    key: options[key]
                    for key in (
                        CONF_ALLOWED_REGION_MODE,
                        CONF_ALLOWED_REGION_COUNTRY,
                        CONF_ALLOWED_REGION_SUBDIVISION,
                    )
                    if key in options
                },
            }
        )
    )
    if (
        current_options[CONF_ALLOWED_REGION_MODE] != ALLOWED_REGION_ANYWHERE
        or current_options[CONF_REGIONAL_LOGIN_THRESHOLDS]
        or region_settings["public_region_enabled"]
    ):
        if CONF_GEOIP_ENABLED in options and not current_options[CONF_GEOIP_ENABLED]:
            raise HomeAssistantError(
                "Turn off Public Region Lock and remove regional login overrides before disabling GeoIP."
            )
        current_options[CONF_GEOIP_ENABLED] = True

    if CONF_DEFAULT_DENY_ENABLED in options:
        await async_validate_panel_network_safety(
            hass,
            current_allowlist_strings(hass),
            current_blocked_network_strings(hass),
            bool(current_options[CONF_DEFAULT_DENY_ENABLED]),
        )
    if (
        client_address
        and current_options[CONF_DEFAULT_DENY_ENABLED]
        and (
            not entry_default_deny_enabled(entry)
            or (
                CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION in options
                and entry.options.get(CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION) is True
                and not current_options[CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION]
                and _current_request_has_verified_link_certificate()
            )
        )
    ):
        client_ip = _normalize_remote_addr(ip_address(client_address))
        if not (
            _is_allowed(client_ip, hass.http.app.get(KEY_ALLOWLIST, ()))
            or _is_allowed(
                client_ip, hass.http.app.get(KEY_INTERNAL_BYPASS_NETWORKS, ())
            )
            or npm_request_has_verified_client(current_request.get())
            or (
                current_options[CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION]
                and _current_request_has_verified_link_certificate()
            )
        ):
            raise HomeAssistantError(
                "This change would block your current connection. "
                "Add your current IP to Allowed IPs or make the change from an allowed connection."
            )
    if current_options[CONF_GEOIP_ENABLED]:
        geoip_path = geoip_database_path(hass)
        if await hass.async_add_executor_job(path_is_file, geoip_path):
            if geoip_reader(hass) is None:
                await async_prepare_geoip_reader(hass)
        elif region_changed and region_settings["public_region_enabled"]:
            raise HomeAssistantError(
                "Download the GeoIP database before enabling Public Region Lock."
            )
        if (
            region_changed
            and region_settings["public_region_enabled"]
            and geoip_reader(hass) is None
        ):
            raise HomeAssistantError(
                "The GeoIP database could not be loaded. Public Region Lock was not changed."
            )
    else:
        close_geoip_reader(hass)
    if region_changed:
        if client_address and region_settings["public_region_enabled"]:
            client_ip = _normalize_remote_addr(ip_address(client_address))
            exempt = _is_allowed(client_ip, hass.http.app.get(KEY_ALLOWLIST, ())) or (
                _is_allowed(
                    client_ip, hass.http.app.get(KEY_INTERNAL_BYPASS_NETWORKS, ())
                )
            )
            if not exempt and not await hass.async_add_executor_job(
                geoip_regions_allow_ip,
                hass,
                client_ip,
                frozenset(region_settings["public_region_rules"]),
            ):
                raise HomeAssistantError(
                    "This Public Region Lock change would block your current connection. "
                    "Keep your current region in the list or make the change from your local network."
                )
        current_options.update(region_settings)
        # The saved list replaces the old single-region selector and overrides.
        current_options[CONF_ALLOWED_REGION_MODE] = ALLOWED_REGION_ANYWHERE
        current_options[CONF_REGIONAL_LOGIN_THRESHOLDS] = {}
    entry = update_entry_options(hass, **current_options)
    apply_ban_settings(hass, entry)
    apply_blocked_networks(hass, entry)
    await async_register_panel(
        hass, sidebar_enabled=bool(current_options[CONF_SIDEBAR_PANEL_ENABLED])
    )
    if npm_enabled is None and npm_protect_all is None:
        schedule_npm_sync(hass)
    else:
        npm_manager = importlib.import_module(
            "custom_components.ip_ban_manager.nginx_proxy_manager"
        )
        npm_config = npm_manager.entry_npm_config(entry)
        enabled = (
            bool(npm_config.get("enabled"))
            if npm_enabled is None
            else coerce_panel_boolean(npm_enabled)
        )
        protect_all = (
            bool(npm_config.get("protect_all_domains"))
            if npm_protect_all is None
            else coerce_panel_boolean(npm_protect_all)
        )
        if enabled:
            await npm_manager.async_enable_npm(hass, protect_all_domains=protect_all)
        else:
            await npm_manager.async_disable_npm(hass, protect_all_domains=protect_all)


def panel_silence_allowlisted_login_notification(
    hass: HomeAssistant,
    ip_address_value: str,
    notification_id: object,
) -> None:
    """Silence allowlisted login notifications from a panel action link."""
    entry = _config_entry(hass)
    try:
        remote_addr = ip_address(ip_address_value)
    except ValueError as err:
        raise HomeAssistantError("Invalid IP address.") from err

    silence_allowlisted_login_notifications(
        hass,
        entry,
        remote_addr,
        notification_id if isinstance(notification_id, str) else None,
    )


def panel_unsilence_allowlisted_login_notification(
    hass: HomeAssistant,
    ip_address_value: str,
) -> None:
    """Unsilence allowlisted login notifications from the admin panel API."""
    entry = _config_entry(hass)
    try:
        remote_addr = ip_address(ip_address_value)
    except ValueError as err:
        raise HomeAssistantError("Invalid IP address.") from err

    unsilence_allowlisted_login_notifications(hass, entry, remote_addr)


async def async_register_static_assets(hass: HomeAssistant) -> None:
    """Register stable local URLs for notification assets."""
    if hass.http.app.get(KEY_STATIC_PATH_REGISTERED):
        return
    if _http_route_registered(hass, NOTIFICATION_ICON_URL):
        hass.http.app[KEY_STATIC_PATH_REGISTERED] = True
        return

    hass.http.app[KEY_STATIC_PATH_REGISTERED] = True
    icon_path = str(Path(__file__).with_name("icon.png"))
    try:
        if hasattr(hass.http, "async_register_static_paths"):
            from homeassistant.components.http import StaticPathConfig

            await hass.http.async_register_static_paths(
                [
                    StaticPathConfig(
                        NOTIFICATION_ICON_URL,
                        icon_path,
                        cache_headers=True,
                    ),
                ]
            )
        else:
            register_static_path = getattr(hass.http, "register_static_path")
            register_static_path(
                NOTIFICATION_ICON_URL,
                icon_path,
                cache_headers=True,
            )
    except Exception:
        hass.http.app.pop(KEY_STATIC_PATH_REGISTERED, None)
        raise


async def async_register_panel(
    hass: HomeAssistant, *, sidebar_enabled: bool = True
) -> None:
    """Register the bundled IP Ban Manager panel."""
    module_url = await async_panel_js_url(hass)
    if (
        hass.data.get(KEY_PANEL_REGISTERED)
        and hass.data.get(KEY_PANEL_SIDEBAR_ENABLED) == sidebar_enabled
        and hass.data.get(KEY_PANEL_MODULE_URL) == module_url
    ):
        return

    if hass.data.get(KEY_PANEL_REGISTERED):
        async_remove_panel(hass)

    from homeassistant.components import frontend

    frontend.async_remove_panel(hass, DOMAIN, warn_if_unknown=False)

    from homeassistant.components import panel_custom

    await panel_custom.async_register_panel(
        hass,
        frontend_url_path=DOMAIN,
        webcomponent_name=f"ip-ban-manager-{module_url.rsplit('/', 1)[-1][:-3]}",
        sidebar_title=ENTRY_TITLE if sidebar_enabled else None,
        sidebar_icon="mdi:shield-lock-outline" if sidebar_enabled else None,
        module_url=module_url,
        require_admin=True,
        config_panel_domain=DOMAIN,
    )
    hass.data[KEY_PANEL_REGISTERED] = True
    hass.data[KEY_PANEL_SIDEBAR_ENABLED] = sidebar_enabled
    hass.data[KEY_PANEL_MODULE_URL] = module_url


def async_remove_panel(hass: HomeAssistant) -> None:
    """Remove the bundled panel during unload."""
    if not hass.data.pop(KEY_PANEL_REGISTERED, False):
        return
    hass.data.pop(KEY_PANEL_SIDEBAR_ENABLED, None)
    hass.data.pop(KEY_PANEL_MODULE_URL, None)

    from homeassistant.components import frontend

    frontend.async_remove_panel(hass, DOMAIN, warn_if_unknown=False)


def _http_route_registered(hass: HomeAssistant, url: str) -> bool:
    """Return whether a URL path already has an HTTP route."""
    for route in hass.http.app.router.routes():
        resource = route.resource
        if resource is not None and resource.canonical == url:
            return True
    return False
