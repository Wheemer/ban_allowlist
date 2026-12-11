"""The IP Ban Manager integration."""

# flake8: noqa: F401

from __future__ import annotations

import ast
import asyncio
import importlib
import inspect
import logging
import sys
import tokenize
from collections.abc import Callable
from threading import RLock
from types import ModuleType
from typing import Any

from homeassistant.components.http.ban import (
    KEY_BAN_MANAGER,
    KEY_LOGIN_THRESHOLD,
    IpBanManager,
)
from homeassistant.config_entries import SOURCE_IMPORT as HA_SOURCE_IMPORT
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryError, HomeAssistantError
from homeassistant.helpers.typing import ConfigType
from homeassistant.util import dt as dt_util

from .activity import async_flush_history as _async_flush_activity_history
from .activity import async_start_history as _async_start_activity_history
from .activity import clear_activity as _clear_activity
from .backup import (
    CONFIG_EXPORT_FORMAT_VERSION,
)
from .backup import (
    async_apply_config_backup_payload as _async_apply_config_backup_payload,
)
from .backup import async_export_config as _async_export_config
from .backup import async_import_config as _async_import_config
from .backup import async_import_config_from_yaml as _async_import_config_from_yaml
from .backup import async_restore_exact_bans as _async_restore_exact_bans
from .backup import config_download_payload as _config_download_payload
from .backup import config_export_payload as _config_export_payload
from .ban_lookup import NetworkAwareBanLookup, _supervisor_internal_networks
from .ban_ops import (
    async_remove_allowlisted_ip_bans as _async_remove_allowlisted_ip_bans,
)
from .ban_ops import async_replace_ip_bans as _async_replace_ip_bans
from .ban_ops import ban_manager as _ban_manager
from .ban_ops import ip_ban_file_payload as _ip_ban_file_payload
from .const import (
    CONF_IP_ADDRESSES,
    DOMAIN,
    LEGACY_DOMAIN,
    SERVICE_ADD_ALLOWLIST_NETWORK,
    SERVICE_ADD_BLOCKED_NETWORK,
    SERVICE_ADD_IP_BAN,
    SERVICE_EXPORT_CONFIG,
    SERVICE_IMPORT_CONFIG,
    SERVICE_REMOVE_ALL_IP_BANS,
    SERVICE_REMOVE_ALLOWLIST_NETWORK,
    SERVICE_REMOVE_BLOCKED_NETWORK,
    SERVICE_REMOVE_IP_BAN,
    SERVICE_UPDATE_GEOIP,
)
from .dns_allowlist import async_refresh_dns_allowlist as _async_refresh_dns_allowlist
from .dns_allowlist import async_start_dns_allowlist as _async_start_dns_allowlist
from .dns_allowlist import async_stop_dns_allowlist as _async_stop_dns_allowlist
from .entry_helpers import (
    entry_allowlisted_login_notifications_enabled as _entry_allowlisted_login_notifications_enabled,
)
from .entry_helpers import entry_geoip_enabled as _entry_geoip_enabled
from .entry_helpers import entry_ip_addresses as _entry_ip_addresses
from .entry_helpers import entry_sidebar_panel_enabled as _entry_sidebar_panel_enabled
from .entry_helpers import parse_allowlist as _parse_allowlist
from .geoip import close_geoip_reader as _close_geoip_reader
from .geoip_lifecycle import (
    async_schedule_geoip_reader_prepare as _async_schedule_geoip_reader_prepare,
)
from .health import (
    INTEGRATION_DISABLED_BY_YAML_ISSUE_ID,
    IP_BAN_DISABLED_ISSUE_ID,
    LEGACY_FOLDER_CLEANUP_FAILED_ISSUE_ID,
    LEGACY_YAML_PRESENT_ISSUE_ID,
)
from .health import (
    async_create_ip_ban_disabled_issue as _async_create_ip_ban_disabled_issue,
)
from .health import (
    async_delete_ip_ban_disabled_issue as _async_delete_ip_ban_disabled_issue,
)
from .health import (
    async_update_emergency_disabled_issue as _async_update_emergency_disabled_issue,
)
from .health import async_update_health_issue as _async_update_health_issue
from .health import async_update_legacy_yaml_issue as _async_update_legacy_yaml_issue
from .http_patches import (
    _ORIGINAL_PROCESS_WRONG_LOGIN,
    _allowlist_process_wrong_login,
    _async_handle_standard_wrong_login,
    _process_allowlisted_wrong_login,
    _request_remote_ip,
)
from .http_patches import install_add_ban_patch as _install_add_ban_patch
from .http_patches import install_load_bans_patch as _install_load_bans_patch
from .http_patches import install_wrong_login_patch as _install_wrong_login_patch
from .http_patches import uninstall_patches as _uninstall_patches
from .http_views import (
    IPBanManagerManageView,
    IPBanManagerNpmRegionAuthorizeView,
    IPBanManagerPanelView,
    IPBanManagerStatusView,
    SilenceAllowlistedLoginNotificationsView,
)
from .http_views import register_http_views as _register_http_views
from .http_views import unregister_http_views as _unregister_http_views
from .legacy_migration import (
    LEGACY_BACKUP_DIR,
    LEGACY_CLEANUP_DIR,
)
from .legacy_migration import (
    async_cleanup_entry_metadata as _async_cleanup_entry_metadata,
)
from .legacy_migration import (
    async_cleanup_legacy_component_folder as _async_cleanup_legacy_component_folder,
)
from .legacy_migration import (
    async_remove_legacy_entries as _async_remove_legacy_entries,
)
from .legacy_migration import (
    async_schedule_legacy_cleanup as _async_schedule_legacy_cleanup,
)
from .legacy_migration import (
    async_schedule_legacy_folder_cleanup as _async_schedule_legacy_folder_cleanup,
)
from .legacy_migration import cleanup_destination as _cleanup_destination
from .metrics import metrics as _metrics
from .network_policy import apply_ban_settings as _apply_ban_settings
from .network_policy import apply_blocked_networks as _apply_blocked_networks
from .network_policy import (
    async_sync_detected_allowlist_defaults as _async_sync_detected_allowlist_defaults,
)
from .network_policy import (
    async_update_internal_bypass_networks as _async_update_internal_bypass_networks,
)
from .network_policy import update_allowlist_entry as _update_allowlist_entry
from .nginx_proxy_manager import setup_npm_sync as _setup_npm_sync
from .nginx_proxy_manager import unload_npm_sync as _unload_npm_sync
from .notifications import (
    ALLOWLISTED_LOGIN_ESCALATION_THRESHOLD,
    ALLOWLISTED_LOGIN_SILENCE_LABEL,
    ALLOWLISTED_LOGIN_SILENCE_URL,
    ATTR_NOTIFICATION_ID,
    INTEGRATION_CONFIG_URL,
    NOTIFICATION_ICON_DATA_URL,
    NOTIFICATION_ICON_URL,
    NOTIFICATION_TITLE,
    PANEL_ACTION_SILENCE_ALLOWLISTED_LOGIN,
    PANEL_ACTION_UNSILENCE_ALLOWLISTED_LOGIN,
)
from .notifications import (
    add_manager_links_to_http_notifications as _add_manager_links_to_http_notifications,
)
from .notifications import (
    allowlisted_login_silence_panel_url as _allowlisted_login_silence_panel_url,
)
from .notifications import (
    create_allowlisted_login_notification as _create_allowlisted_login_notification,
)
from .notifications import create_manager_notification as _create_manager_notification
from .notifications import handle_http_notifications as _handle_http_notifications
from .panel import async_panel_set_options as _async_panel_set_options
from .panel import async_register_panel as _async_register_panel
from .panel import async_register_static_assets as _async_register_static_assets
from .panel import async_remove_panel as _async_remove_panel
from .runtime_lifecycle import async_drain_runtime, open_runtime
from .services import (
    IP_ADDRESS_SCHEMA,
    NETWORK_SCHEMA,
    REGISTERED_SERVICES,
    REMOVE_ALL_IP_BANS_SCHEMA,
)
from .services import register_services as _register_services
from .status import current_status
from .storage_keys import (
    KEY_ALLOWLIST,
    KEY_BAN_FILE_WRITE_LOCK,
    KEY_BLOCKED_NETWORKS,
    KEY_BLOCKED_REQUEST_LOG_STATE,
    KEY_CONFIG_ENTRY,
    KEY_DEFAULT_DENY,
    KEY_EMERGENCY_DISABLED,
    KEY_GEOIP_READER_PREPARE_TASK,
    KEY_HEALTH,
    KEY_HTTP_VIEW_HANDLERS,
    KEY_HTTP_VIEWS,
    KEY_INTERNAL_BYPASS_NETWORKS,
    KEY_LEGACY_CLEANUP_SCHEDULED,
    KEY_LEGACY_FOLDER_CLEANUP_TASK,
    KEY_METRICS,
    KEY_ORIGINAL_ADD_BAN,
    KEY_ORIGINAL_LOAD_BANS,
    KEY_ORIGINAL_LOGIN_THRESHOLD,
    KEY_PANEL_REGISTERED,
    KEY_PANEL_SIDEBAR_ENABLED,
    KEY_REVERSE_DNS_CACHE,
    KEY_SETUP_IN_PROGRESS,
    KEY_STATIC_PATH_REGISTERED,
)
from .yaml_config import CONFIG_SCHEMA  # noqa: F401
from .yaml_config import (
    async_emergency_disable_requested as _async_emergency_disable_requested,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = ["sensor"]
_PLATFORMS_SETUP_STARTED = "ip_ban_manager_platforms_setup_started"
_RELOAD_LOCK = RLock()

_RELOADABLE_MODULES = (
    "custom_components.ip_ban_manager.const",
    "custom_components.ip_ban_manager.runtime_options",
    "custom_components.ip_ban_manager.ip_utils",
    "custom_components.ip_ban_manager.entry_meta",
    "custom_components.ip_ban_manager.file_store",
    "custom_components.ip_ban_manager.internal_networks",
    "custom_components.ip_ban_manager.ha_compat",
    "custom_components.ip_ban_manager.i18n",
    "custom_components.ip_ban_manager.audit",
    "custom_components.ip_ban_manager.metrics",
    "custom_components.ip_ban_manager.entry_helpers",
    "custom_components.ip_ban_manager.region_rules",
    "custom_components.ip_ban_manager.activity",
    "custom_components.ip_ban_manager.blocked_request_log",
    "custom_components.ip_ban_manager.npm_mtls",
    "custom_components.ip_ban_manager.link_certificates",
    "custom_components.ip_ban_manager.npm_wizard",
    "custom_components.ip_ban_manager.ban_lookup",
    "custom_components.ip_ban_manager.ban_ops",
    "custom_components.ip_ban_manager.geoip_cache",
    "custom_components.ip_ban_manager.geoip",
    "custom_components.ip_ban_manager.reverse_dns",
    "custom_components.ip_ban_manager.dns_allowlist",
    "custom_components.ip_ban_manager.geoip_lifecycle",
    "custom_components.ip_ban_manager.health",
    "custom_components.ip_ban_manager.legacy_migration",
    "custom_components.ip_ban_manager.network_policy",
    "custom_components.ip_ban_manager.nginx_proxy_manager",
    "custom_components.ip_ban_manager.notifications",
    "custom_components.ip_ban_manager.panel_assets",
    "custom_components.ip_ban_manager.panel",
    "custom_components.ip_ban_manager.configuration_transaction",
    "custom_components.ip_ban_manager.backup",
    "custom_components.ip_ban_manager.http_patches",
    "custom_components.ip_ban_manager.http_views",
    "custom_components.ip_ban_manager.services",
    "custom_components.ip_ban_manager.status",
    "custom_components.ip_ban_manager.sensor",
    "custom_components.ip_ban_manager.yaml_config",
)

_RELOADABLE_BINDINGS: dict[str, tuple[str, str]] = {
    "CONF_IP_ADDRESSES": ("const", "CONF_IP_ADDRESSES"),
    "DOMAIN": ("const", "DOMAIN"),
    "LEGACY_DOMAIN": ("const", "LEGACY_DOMAIN"),
    "SERVICE_ADD_ALLOWLIST_NETWORK": ("const", "SERVICE_ADD_ALLOWLIST_NETWORK"),
    "SERVICE_ADD_BLOCKED_NETWORK": ("const", "SERVICE_ADD_BLOCKED_NETWORK"),
    "SERVICE_ADD_IP_BAN": ("const", "SERVICE_ADD_IP_BAN"),
    "SERVICE_EXPORT_CONFIG": ("const", "SERVICE_EXPORT_CONFIG"),
    "SERVICE_IMPORT_CONFIG": ("const", "SERVICE_IMPORT_CONFIG"),
    "SERVICE_REMOVE_ALL_IP_BANS": ("const", "SERVICE_REMOVE_ALL_IP_BANS"),
    "SERVICE_REMOVE_ALLOWLIST_NETWORK": (
        "const",
        "SERVICE_REMOVE_ALLOWLIST_NETWORK",
    ),
    "SERVICE_REMOVE_BLOCKED_NETWORK": ("const", "SERVICE_REMOVE_BLOCKED_NETWORK"),
    "SERVICE_REMOVE_IP_BAN": ("const", "SERVICE_REMOVE_IP_BAN"),
    "SERVICE_UPDATE_GEOIP": ("const", "SERVICE_UPDATE_GEOIP"),
    "CONFIG_EXPORT_FORMAT_VERSION": ("backup", "CONFIG_EXPORT_FORMAT_VERSION"),
    "_async_apply_config_backup_payload": (
        "backup",
        "async_apply_config_backup_payload",
    ),
    "_async_export_config": ("backup", "async_export_config"),
    "_async_import_config": ("backup", "async_import_config"),
    "_async_import_config_from_yaml": ("backup", "async_import_config_from_yaml"),
    "_async_restore_exact_bans": ("backup", "async_restore_exact_bans"),
    "_config_download_payload": ("backup", "config_download_payload"),
    "_config_export_payload": ("backup", "config_export_payload"),
    "NetworkAwareBanLookup": ("ban_lookup", "NetworkAwareBanLookup"),
    "_supervisor_internal_networks": ("ban_lookup", "_supervisor_internal_networks"),
    "_async_remove_allowlisted_ip_bans": (
        "ban_ops",
        "async_remove_allowlisted_ip_bans",
    ),
    "_async_replace_ip_bans": ("ban_ops", "async_replace_ip_bans"),
    "_ban_manager": ("ban_ops", "ban_manager"),
    "_ip_ban_file_payload": ("ban_ops", "ip_ban_file_payload"),
    "_entry_allowlisted_login_notifications_enabled": (
        "entry_helpers",
        "entry_allowlisted_login_notifications_enabled",
    ),
    "_entry_geoip_enabled": ("entry_helpers", "entry_geoip_enabled"),
    "_entry_ip_addresses": ("entry_helpers", "entry_ip_addresses"),
    "_entry_sidebar_panel_enabled": ("entry_helpers", "entry_sidebar_panel_enabled"),
    "_parse_allowlist": ("entry_helpers", "parse_allowlist"),
    "_async_refresh_dns_allowlist": ("dns_allowlist", "async_refresh_dns_allowlist"),
    "_async_start_dns_allowlist": ("dns_allowlist", "async_start_dns_allowlist"),
    "_async_stop_dns_allowlist": ("dns_allowlist", "async_stop_dns_allowlist"),
    "_close_geoip_reader": ("geoip", "close_geoip_reader"),
    "_async_schedule_geoip_reader_prepare": (
        "geoip_lifecycle",
        "async_schedule_geoip_reader_prepare",
    ),
    "INTEGRATION_DISABLED_BY_YAML_ISSUE_ID": (
        "health",
        "INTEGRATION_DISABLED_BY_YAML_ISSUE_ID",
    ),
    "IP_BAN_DISABLED_ISSUE_ID": ("health", "IP_BAN_DISABLED_ISSUE_ID"),
    "LEGACY_FOLDER_CLEANUP_FAILED_ISSUE_ID": (
        "health",
        "LEGACY_FOLDER_CLEANUP_FAILED_ISSUE_ID",
    ),
    "LEGACY_YAML_PRESENT_ISSUE_ID": ("health", "LEGACY_YAML_PRESENT_ISSUE_ID"),
    "_async_create_ip_ban_disabled_issue": (
        "health",
        "async_create_ip_ban_disabled_issue",
    ),
    "_async_delete_ip_ban_disabled_issue": (
        "health",
        "async_delete_ip_ban_disabled_issue",
    ),
    "_async_update_emergency_disabled_issue": (
        "health",
        "async_update_emergency_disabled_issue",
    ),
    "_async_update_health_issue": ("health", "async_update_health_issue"),
    "_async_update_legacy_yaml_issue": ("health", "async_update_legacy_yaml_issue"),
    "_ORIGINAL_PROCESS_WRONG_LOGIN": ("http_patches", "_ORIGINAL_PROCESS_WRONG_LOGIN"),
    "_allowlist_process_wrong_login": (
        "http_patches",
        "_allowlist_process_wrong_login",
    ),
    "_async_handle_standard_wrong_login": (
        "http_patches",
        "_async_handle_standard_wrong_login",
    ),
    "_process_allowlisted_wrong_login": (
        "http_patches",
        "_process_allowlisted_wrong_login",
    ),
    "_request_remote_ip": ("http_patches", "_request_remote_ip"),
    "_install_add_ban_patch": ("http_patches", "install_add_ban_patch"),
    "_install_load_bans_patch": ("http_patches", "install_load_bans_patch"),
    "_install_wrong_login_patch": ("http_patches", "install_wrong_login_patch"),
    "_uninstall_patches": ("http_patches", "uninstall_patches"),
    "IPBanManagerManageView": ("http_views", "IPBanManagerManageView"),
    "IPBanManagerNpmRegionAuthorizeView": (
        "http_views",
        "IPBanManagerNpmRegionAuthorizeView",
    ),
    "IPBanManagerPanelView": ("http_views", "IPBanManagerPanelView"),
    "IPBanManagerStatusView": ("http_views", "IPBanManagerStatusView"),
    "SilenceAllowlistedLoginNotificationsView": (
        "http_views",
        "SilenceAllowlistedLoginNotificationsView",
    ),
    "_register_http_views": ("http_views", "register_http_views"),
    "_unregister_http_views": ("http_views", "unregister_http_views"),
    "LEGACY_BACKUP_DIR": ("legacy_migration", "LEGACY_BACKUP_DIR"),
    "LEGACY_CLEANUP_DIR": ("legacy_migration", "LEGACY_CLEANUP_DIR"),
    "_async_cleanup_entry_metadata": (
        "legacy_migration",
        "async_cleanup_entry_metadata",
    ),
    "_async_cleanup_legacy_component_folder": (
        "legacy_migration",
        "async_cleanup_legacy_component_folder",
    ),
    "_async_remove_legacy_entries": ("legacy_migration", "async_remove_legacy_entries"),
    "_async_schedule_legacy_cleanup": (
        "legacy_migration",
        "async_schedule_legacy_cleanup",
    ),
    "_async_schedule_legacy_folder_cleanup": (
        "legacy_migration",
        "async_schedule_legacy_folder_cleanup",
    ),
    "_cleanup_destination": ("legacy_migration", "cleanup_destination"),
    "_metrics": ("metrics", "metrics"),
    "_apply_ban_settings": ("network_policy", "apply_ban_settings"),
    "_apply_blocked_networks": ("network_policy", "apply_blocked_networks"),
    "_async_sync_detected_allowlist_defaults": (
        "network_policy",
        "async_sync_detected_allowlist_defaults",
    ),
    "_async_update_internal_bypass_networks": (
        "network_policy",
        "async_update_internal_bypass_networks",
    ),
    "_update_allowlist_entry": ("network_policy", "update_allowlist_entry"),
    "_setup_npm_sync": ("nginx_proxy_manager", "setup_npm_sync"),
    "_unload_npm_sync": ("nginx_proxy_manager", "unload_npm_sync"),
    "ALLOWLISTED_LOGIN_ESCALATION_THRESHOLD": (
        "notifications",
        "ALLOWLISTED_LOGIN_ESCALATION_THRESHOLD",
    ),
    "ALLOWLISTED_LOGIN_SILENCE_LABEL": (
        "notifications",
        "ALLOWLISTED_LOGIN_SILENCE_LABEL",
    ),
    "ALLOWLISTED_LOGIN_SILENCE_URL": ("notifications", "ALLOWLISTED_LOGIN_SILENCE_URL"),
    "ATTR_NOTIFICATION_ID": ("notifications", "ATTR_NOTIFICATION_ID"),
    "INTEGRATION_CONFIG_URL": ("notifications", "INTEGRATION_CONFIG_URL"),
    "NOTIFICATION_ICON_DATA_URL": ("notifications", "NOTIFICATION_ICON_DATA_URL"),
    "NOTIFICATION_ICON_URL": ("notifications", "NOTIFICATION_ICON_URL"),
    "NOTIFICATION_TITLE": ("notifications", "NOTIFICATION_TITLE"),
    "PANEL_ACTION_SILENCE_ALLOWLISTED_LOGIN": (
        "notifications",
        "PANEL_ACTION_SILENCE_ALLOWLISTED_LOGIN",
    ),
    "PANEL_ACTION_UNSILENCE_ALLOWLISTED_LOGIN": (
        "notifications",
        "PANEL_ACTION_UNSILENCE_ALLOWLISTED_LOGIN",
    ),
    "_add_manager_links_to_http_notifications": (
        "notifications",
        "add_manager_links_to_http_notifications",
    ),
    "_allowlisted_login_silence_panel_url": (
        "notifications",
        "allowlisted_login_silence_panel_url",
    ),
    "_create_allowlisted_login_notification": (
        "notifications",
        "create_allowlisted_login_notification",
    ),
    "_create_manager_notification": ("notifications", "create_manager_notification"),
    "_handle_http_notifications": ("notifications", "handle_http_notifications"),
    "_async_panel_set_options": ("panel", "async_panel_set_options"),
    "_async_register_panel": ("panel", "async_register_panel"),
    "_async_register_static_assets": ("panel", "async_register_static_assets"),
    "_async_remove_panel": ("panel", "async_remove_panel"),
    "IP_ADDRESS_SCHEMA": ("services", "IP_ADDRESS_SCHEMA"),
    "NETWORK_SCHEMA": ("services", "NETWORK_SCHEMA"),
    "REGISTERED_SERVICES": ("services", "REGISTERED_SERVICES"),
    "REMOVE_ALL_IP_BANS_SCHEMA": ("services", "REMOVE_ALL_IP_BANS_SCHEMA"),
    "_register_services": ("services", "register_services"),
    "current_status": ("status", "current_status"),
    "CONFIG_SCHEMA": ("yaml_config", "CONFIG_SCHEMA"),
    "_async_emergency_disable_requested": (
        "yaml_config",
        "async_emergency_disable_requested",
    ),
    "_async_start_activity_history": (
        "activity",
        "async_start_history",
    ),
    "_async_flush_activity_history": ("activity", "async_flush_history"),
    "_clear_activity": ("activity", "clear_activity"),
}


def _reload_runtime_modules_sync() -> None:
    """Reload IP Ban Manager submodules so config-entry reloads pick up new code."""
    with _RELOAD_LOCK:
        for name in _RELOADABLE_MODULES:
            importlib.import_module(name)
        snapshots = {
            module: dict(vars(module))
            for name, module in tuple(sys.modules.items())
            if module is not None
            and (name == __package__ or name.startswith(f"{__package__}."))
        }
        try:
            _reload_runtime_modules_locked()
        except BaseException:
            for module, namespace in snapshots.items():
                current = vars(module)
                for binding in tuple(current):
                    if binding not in namespace:
                        current.pop(binding, None)
                current.update(namespace)
            raise


def _reload_runtime_modules_locked() -> None:
    """Reload only after calls have drained, restoring imported aliases as a unit."""
    importlib.invalidate_caches()
    modules: dict[str, ModuleType] = {}
    imported: list[tuple[ModuleType, str, str, str]] = []
    for module_name in _RELOADABLE_MODULES:
        module = importlib.import_module(module_name)
        modules[module_name.rsplit(".", 1)[-1]] = importlib.reload(module)
        if module.__file__:
            with tokenize.open(module.__file__) as source:
                tree = ast.parse(source.read())
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                    owner = f"{__package__}.{node.module}"
                    if owner in _RELOADABLE_MODULES:
                        imported.extend(
                            (module, alias.asname or alias.name, owner, alias.name)
                            for alias in node.names
                            if alias.name != "*"
                        )

    for module, binding, owner, attribute in imported:
        setattr(module, binding, getattr(sys.modules[owner], attribute))

    # Imports in an earlier-reloaded module can still reference a later module's
    # previous functions/classes. Rebind these after the complete reload pass.
    reloaded = set(_RELOADABLE_MODULES)
    for name, module in tuple(sys.modules.items()):
        if module is None or not name.startswith("custom_components.ip_ban_manager"):
            continue
        for binding, value in tuple(vars(module).items()):
            if not (inspect.isfunction(value) or inspect.isclass(value)):
                continue
            owner = getattr(value, "__module__", "")
            if owner not in reloaded:
                continue
            replacement = getattr(sys.modules[owner], value.__name__, None)
            if replacement is not None:
                setattr(module, binding, replacement)

    globals().update(
        {
            binding: getattr(modules[module_name], attribute)
            for binding, (module_name, attribute) in _RELOADABLE_BINDINGS.items()
        }
    )


async def _async_reload_runtime_modules(hass: HomeAssistant) -> None:
    """Reload IP Ban Manager code off the event loop before setting up an entry."""
    await async_drain_runtime(hass)
    pending = hass.async_add_executor_job(_reload_runtime_modules_sync)
    try:
        await asyncio.shield(pending)
    except asyncio.CancelledError:
        await pending
        raise


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up IP Ban Manager and import YAML configuration."""
    emergency_disabled = await _async_emergency_disable_requested(hass, config)
    hass.data[KEY_EMERGENCY_DISABLED] = emergency_disabled
    _async_update_emergency_disabled_issue(hass, emergency_disabled)
    if emergency_disabled:
        _LOGGER.warning("IP Ban Manager is disabled by emergency override")
        return True

    _async_update_legacy_yaml_issue(hass, config)

    if hass.config_entries.async_entries(DOMAIN):
        _async_schedule_legacy_cleanup(hass)

    yaml_config = config.get(DOMAIN) or config.get(LEGACY_DOMAIN)
    if yaml_config is not None and CONF_IP_ADDRESSES in yaml_config:
        hass.async_create_task(
            hass.config_entries.flow.async_init(
                DOMAIN,
                context={"source": HA_SOURCE_IMPORT},
                data={CONF_IP_ADDRESSES: yaml_config[CONF_IP_ADDRESSES]},
            )
        )

    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up IP Ban Manager from a config entry."""
    hass.data[KEY_SETUP_IN_PROGRESS] = True
    hass.data[_PLATFORMS_SETUP_STARTED] = False
    try:
        return await _async_setup_entry(hass, entry)
    except BaseException:
        try:
            try:
                if hass.data.pop(_PLATFORMS_SETUP_STARTED, False):
                    await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
            finally:
                await _async_unload_runtime(hass)
        except Exception:
            _LOGGER.exception("Could not clean up IP Ban Manager after setup failed")
        raise
    finally:
        hass.data.pop(KEY_SETUP_IN_PROGRESS, None)


async def _async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Install runtime hooks with cleanup provided by the setup entry point."""
    if hass.data.get(KEY_EMERGENCY_DISABLED):
        _LOGGER.warning(
            "IP Ban Manager config entry setup skipped because ip_ban_manager is disabled"
        )
        _async_update_emergency_disabled_issue(hass, True)
        return True

    await _async_reload_runtime_modules(hass)
    from .live_settings import (
        REINSTALLED_FROM_DISK,
        async_load_settings,
        async_save_settings,
        notify_restored_restrictions,
    )

    reinstalled = await async_load_settings(hass, entry)
    _async_start_activity_history(hass)
    _async_cleanup_entry_metadata(hass, entry)
    _async_schedule_legacy_cleanup(hass)
    _async_schedule_legacy_folder_cleanup(hass)
    hass.http.app[KEY_CONFIG_ENTRY] = entry
    open_runtime(hass)
    hass.data.pop("ip_ban_manager_local_region_stopping", None)
    hass.http.app[KEY_ALLOWLIST] = _parse_allowlist(_entry_ip_addresses(entry))

    try:
        ban_manager: IpBanManager = hass.http.app[KEY_BAN_MANAGER]
    except KeyError:
        _LOGGER.warning(
            "Can't find ban manager. ip_ban_manager requires http.ip_ban_enabled to be True, so disabling."
        )
        _async_create_ip_ban_disabled_issue(hass)
        raise ConfigEntryError(
            "Enable Home Assistant IP banning before setting up IP Ban Manager."
        )
    _async_delete_ip_ban_disabled_issue(hass)
    _apply_ban_settings(hass, entry)
    _apply_blocked_networks(hass, entry)
    _install_load_bans_patch(hass, ban_manager)
    _install_wrong_login_patch()
    _install_add_ban_patch(hass, ban_manager)
    await _async_register_static_assets(hass)
    await _async_register_panel(
        hass, sidebar_enabled=_entry_sidebar_panel_enabled(entry)
    )
    _register_http_views(hass)
    _LOGGER.debug("Ban manager %s", ban_manager)
    await _async_update_internal_bypass_networks(hass)
    await _async_sync_detected_allowlist_defaults(hass)
    await _async_start_dns_allowlist(hass)
    if _entry_geoip_enabled(entry):
        from .entry_helpers import entry_allowed_region_mode
        from .geoip import async_prepare_geoip_reader
        from .region_rules import entry_public_region_settings

        if (
            entry_public_region_settings(hass, entry)["public_region_enabled"]
            or entry_allowed_region_mode(entry) != "anywhere"
        ):
            await async_prepare_geoip_reader(hass)
        else:
            _async_schedule_geoip_reader_prepare(hass)
    _apply_ban_settings(hass, entry)
    _apply_blocked_networks(hass, entry)
    await _async_remove_allowlisted_ip_bans(hass)
    allowlist = hass.http.app[KEY_ALLOWLIST]

    if len(allowlist) == 0:
        _LOGGER.info("Not setting allowlist, as no IPs set")
    else:
        _LOGGER.info("Setting allowlist with %s", [str(ip) for ip in allowlist])

    _handle_http_notifications(hass)

    _register_services(hass)
    from .nginx_proxy_manager import entry_npm_config
    from .npm_mtls import selected_npm_mtls
    from .npm_wizard import async_start_npm_listener

    npm_config = entry_npm_config(entry)
    host_id = npm_config.get("proxy_host_id")
    if (
        npm_config.get("enabled")
        and isinstance(host_id, int)
        and selected_npm_mtls(npm_config, host_id).get("listener_probe")
    ):
        try:
            await async_start_npm_listener(hass, host_id)
        except HomeAssistantError:
            _LOGGER.exception("Separate NPM HTTPS listener could not start")
    _setup_npm_sync(hass)
    hass.data[_PLATFORMS_SETUP_STARTED] = True
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    hass.data.pop(KEY_SETUP_IN_PROGRESS, None)
    await _async_update_health_issue(hass)

    from .geoip import start_geoip_updates

    start_geoip_updates(hass)
    if reinstalled:
        notify_restored_restrictions(hass, entry)
        hass.config_entries.async_update_entry(
            entry,
            data={
                key: value
                for key, value in entry.data.items()
                if key != REINSTALLED_FROM_DISK
            },
        )
    await async_save_settings(hass, entry)
    entry.async_on_unload(entry.add_update_listener(async_save_settings))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload IP Ban Manager."""
    await async_drain_runtime(hass)
    if hass.data.get(
        _PLATFORMS_SETUP_STARTED
    ) and not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        open_runtime(hass)
        return False
    hass.data.pop(_PLATFORMS_SETUP_STARTED, None)
    from .live_settings import async_flush_settings

    await async_flush_settings(hass, entry)
    await _async_unload_runtime(hass)
    return True


async def _async_unload_runtime(hass: HomeAssistant) -> None:
    """Release integration-owned runtime after platform unload or failed setup."""
    await async_drain_runtime(hass)
    _unregister_http_views(hass)
    await _unload_npm_sync(hass)
    _async_remove_panel(hass)
    await _async_stop_dns_allowlist(hass)
    from .legacy_migration import async_stop_legacy_work

    await async_stop_legacy_work(hass)
    from .geoip import async_stop_local_region, stop_geoip_updates
    from .npm_wizard import async_stop_npm_listener

    await async_stop_npm_listener(hass)
    await stop_geoip_updates(hass)
    await async_stop_local_region(hass)
    from .reverse_dns import async_stop_reverse_dns

    await async_stop_reverse_dns(hass)
    tasks: list[asyncio.Task[object]] = []
    legacy_cleanup_task = hass.data.pop(KEY_LEGACY_FOLDER_CLEANUP_TASK, None)
    if legacy_cleanup_task is not None:
        if not legacy_cleanup_task.done():
            legacy_cleanup_task.cancel()
        tasks.append(legacy_cleanup_task)
    geoip_prepare_task = hass.http.app.pop(KEY_GEOIP_READER_PREPARE_TASK, None)
    if geoip_prepare_task is not None:
        if not geoip_prepare_task.done():
            geoip_prepare_task.cancel()
        tasks.append(geoip_prepare_task)
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    _close_geoip_reader(hass)
    _uninstall_patches(hass)
    if KEY_ORIGINAL_LOGIN_THRESHOLD in hass.http.app:
        hass.http.app[KEY_LOGIN_THRESHOLD] = hass.http.app.pop(
            KEY_ORIGINAL_LOGIN_THRESHOLD
        )
    await _async_flush_activity_history(hass)
    hass.http.app.pop(KEY_ALLOWLIST, None)
    hass.http.app.pop(KEY_BLOCKED_NETWORKS, None)
    hass.http.app.pop(KEY_CONFIG_ENTRY, None)
    hass.http.app.pop(KEY_DEFAULT_DENY, None)
    hass.http.app.pop(KEY_INTERNAL_BYPASS_NETWORKS, None)
    hass.http.app.pop(KEY_REVERSE_DNS_CACHE, None)
    hass.data.pop("ip_ban_manager_activity_location_cache", None)
    hass.data.pop("ip_ban_manager_npm_region_auth_cache", None)
    hass.data.pop("ip_ban_manager_npm_region_auth_misses", None)
    # Static asset routes are process-lifetime in Home Assistant; leave
    # KEY_STATIC_PATH_REGISTERED set so unload/reload does not double-register.
    hass.data.pop(KEY_HEALTH, None)
    hass.data.pop(KEY_METRICS, None)
    hass.data.pop(KEY_BAN_FILE_WRITE_LOCK, None)
    hass.data.pop(KEY_BLOCKED_REQUEST_LOG_STATE, None)
    _clear_activity(hass)
    hass.data.pop("ip_ban_manager_activity_history", None)
    hass.data.pop("ip_ban_manager_activity_history_loaded", None)
    for service in REGISTERED_SERVICES:
        if hass.services.has_service(DOMAIN, service):
            hass.services.async_remove(DOMAIN, service)
    from homeassistant.helpers import issue_registry as ir

    from .health import (
        HEALTH_CHECK_FAILED_ISSUE_ID,
        LINK_CERTIFICATE_SETUP_ISSUE_ID,
        clear_health_grace,
    )

    clear_health_grace(hass, invalidate=True)
    ir.async_delete_issue(hass, DOMAIN, HEALTH_CHECK_FAILED_ISSUE_ID)
    ir.async_delete_issue(hass, DOMAIN, LINK_CERTIFICATE_SETUP_ISSUE_ID)
