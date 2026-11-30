"""Home Assistant service registration for IP Ban Manager."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from functools import wraps
from typing import Any

import voluptuous as vol
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.service import async_register_admin_service

from .audit import mutation_source, record_geoip_updated
from .backup import async_export_config, async_import_config
from .ban_ops import async_add_ip_ban, async_remove_all_ip_bans, async_remove_ip_ban
from .const import (
    ATTR_CONFIRM,
    ATTR_IP_ADDRESS,
    ATTR_NETWORK,
    DOMAIN,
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
    SOURCE_SERVICE,
)
from .geoip import async_download_geoip_database
from .live_settings import async_require_saved_settings
from .network_policy import (
    async_add_allowlist_network,
    async_add_blocked_network,
    async_remove_allowlist_network,
    async_remove_blocked_network,
)
from .runtime_lifecycle import runtime_operation

IP_ADDRESS_SCHEMA = vol.Schema({vol.Required(ATTR_IP_ADDRESS): cv.string})
NETWORK_SCHEMA = vol.Schema({vol.Required(ATTR_NETWORK): cv.string})
SERVICE_SET_PUBLIC_REGION_LOCK = "set_public_region_lock"
PUBLIC_REGION_LOCK_SCHEMA = vol.Schema({vol.Required("enabled"): cv.boolean})
REMOVE_ALL_IP_BANS_SCHEMA = vol.Schema(
    {vol.Required(ATTR_CONFIRM, default=False): cv.boolean}
)

REGISTERED_SERVICES = (
    SERVICE_ADD_IP_BAN,
    SERVICE_REMOVE_IP_BAN,
    SERVICE_REMOVE_ALL_IP_BANS,
    SERVICE_ADD_ALLOWLIST_NETWORK,
    SERVICE_REMOVE_ALLOWLIST_NETWORK,
    SERVICE_ADD_BLOCKED_NETWORK,
    SERVICE_REMOVE_BLOCKED_NETWORK,
    SERVICE_EXPORT_CONFIG,
    SERVICE_IMPORT_CONFIG,
    SERVICE_UPDATE_GEOIP,
    SERVICE_SET_PUBLIC_REGION_LOCK,
)


def register_services(hass: HomeAssistant) -> None:  # noqa: D202
    """Register live ban and allowlist management services."""

    def owned(
        handler: Callable[[ServiceCall], Coroutine[Any, Any, None]],
    ) -> Callable[[ServiceCall], Coroutine[Any, Any, None]]:
        @wraps(handler)
        async def run(call: ServiceCall) -> None:
            async with runtime_operation(hass):
                await handler(call)
                await async_require_saved_settings(hass)

        return run

    @owned
    async def add_ip_ban(call: ServiceCall) -> None:
        with mutation_source(SOURCE_SERVICE):
            await async_add_ip_ban(hass, call.data[ATTR_IP_ADDRESS])

    @owned
    async def remove_ip_ban(call: ServiceCall) -> None:
        await async_remove_ip_ban(hass, call.data[ATTR_IP_ADDRESS])

    @owned
    async def remove_all_ip_bans(call: ServiceCall) -> None:
        if not call.data[ATTR_CONFIRM]:
            raise ServiceValidationError(
                translation_domain=DOMAIN,
                translation_key="clear_all_ip_bans_confirmation_required",
            )
        await async_remove_all_ip_bans(hass)

    @owned
    async def add_allowlist_network(call: ServiceCall) -> None:
        await async_add_allowlist_network(hass, call.data[ATTR_NETWORK])

    @owned
    async def remove_allowlist_network(call: ServiceCall) -> None:
        await async_remove_allowlist_network(hass, call.data[ATTR_NETWORK])

    @owned
    async def add_blocked_network(call: ServiceCall) -> None:
        await async_add_blocked_network(hass, call.data[ATTR_NETWORK])

    @owned
    async def remove_blocked_network(call: ServiceCall) -> None:
        await async_remove_blocked_network(hass, call.data[ATTR_NETWORK])

    @owned
    async def export_config(call: ServiceCall) -> None:
        await async_export_config(hass)

    @owned
    async def import_config(call: ServiceCall) -> None:
        await async_import_config(hass)

    @owned
    async def update_geoip(call: ServiceCall) -> None:
        await async_download_geoip_database(hass)
        record_geoip_updated(hass, SOURCE_SERVICE)

    @owned
    async def set_public_region_lock(call: ServiceCall) -> None:
        from .panel import async_panel_set_options

        with mutation_source(SOURCE_SERVICE):
            await async_panel_set_options(
                hass,
                {"public_region_enabled": call.data["enabled"], "confirmed": True},
            )

    async_register_admin_service(
        hass, DOMAIN, SERVICE_ADD_IP_BAN, add_ip_ban, schema=IP_ADDRESS_SCHEMA
    )
    async_register_admin_service(
        hass, DOMAIN, SERVICE_REMOVE_IP_BAN, remove_ip_ban, schema=IP_ADDRESS_SCHEMA
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_REMOVE_ALL_IP_BANS,
        remove_all_ip_bans,
        schema=REMOVE_ALL_IP_BANS_SCHEMA,
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_ADD_ALLOWLIST_NETWORK,
        add_allowlist_network,
        schema=NETWORK_SCHEMA,
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_REMOVE_ALLOWLIST_NETWORK,
        remove_allowlist_network,
        schema=NETWORK_SCHEMA,
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_ADD_BLOCKED_NETWORK,
        add_blocked_network,
        schema=NETWORK_SCHEMA,
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_REMOVE_BLOCKED_NETWORK,
        remove_blocked_network,
        schema=NETWORK_SCHEMA,
    )
    async_register_admin_service(hass, DOMAIN, SERVICE_EXPORT_CONFIG, export_config)
    async_register_admin_service(hass, DOMAIN, SERVICE_IMPORT_CONFIG, import_config)
    async_register_admin_service(hass, DOMAIN, SERVICE_UPDATE_GEOIP, update_geoip)
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_SET_PUBLIC_REGION_LOCK,
        set_public_region_lock,
        schema=PUBLIC_REGION_LOCK_SCHEMA,
    )
