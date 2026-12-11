"""Home Assistant HTTP ban monkey-patches for IP Ban Manager."""

from __future__ import annotations

import logging
import sys
from contextvars import ContextVar
from ipaddress import ip_address

from aiohttp.web import HTTPServiceUnavailable, Request
from homeassistant.components.http import ban as http_ban
from homeassistant.components.http.ban import (
    KEY_BAN_MANAGER,
    KEY_FAILED_LOGIN_ATTEMPTS,
    NOTIFICATION_ID_BAN,
    NOTIFICATION_ID_LOGIN,
    IpBanManager,
)
from homeassistant.components.http.const import KEY_HASS
from homeassistant.core import HomeAssistant

from .activity import record_activity
from .audit import (
    current_mutation_source,
    record_ip_banned,
    record_login_failed,
    record_login_threshold_reached,
)
from .ban_lookup import (
    NetworkAwareBanLookup,
    _current_request_has_verified_link_certificate,
    _is_allowed,
    _normalize_remote_addr,
    exact_ban_membership,
)
from .ban_ops import ban_file_lock
from .const import SOURCE_AUTO
from .entry_helpers import allowlisted_logins_can_ban
from .geoip import effective_login_threshold_for_ip, regional_login_threshold_for_ip
from .ha_compat import assert_http_ban_hooks_available
from .network_policy import apply_blocked_networks
from .notifications import (
    create_allowlisted_login_notification,
    format_remote_display,
    notifications_enabled,
    should_notify_allowlisted_login,
)
from .reverse_dns import async_reverse_dns_name
from .runtime_lifecycle import RuntimeClosingError, runtime_operation
from .storage_keys import (
    KEY_ALLOWLIST,
    KEY_CONFIG_ENTRY,
    KEY_INTERNAL_BYPASS_NETWORKS,
    KEY_ORIGINAL_ADD_BAN,
    KEY_ORIGINAL_LOAD_BANS,
    IPAddress,
)

_LOGGER = logging.getLogger(__name__)

# importlib.reload retains module globals; never capture our installed wrapper.
_ORIGINAL_PROCESS_WRONG_LOGIN = globals().get(
    "_ORIGINAL_PROCESS_WRONG_LOGIN", http_ban.process_wrong_login
)
_ACTIVE_LOGIN_THRESHOLD: ContextVar[int | None] = ContextVar(
    "ip_ban_manager_active_login_threshold", default=None
)


def _handle_http_notifications(hass: HomeAssistant) -> None:
    """Rewrite Home Assistant HTTP notifications using the current module code."""
    from .notifications import handle_http_notifications

    handle_http_notifications(hass)


def _schedule_http_notification_rewrite(hass: HomeAssistant) -> None:
    """Rewrite again after Home Assistant finishes same-turn notification work."""
    hass.loop.call_soon(_handle_http_notifications, hass)


def _request_remote_ip(request: Request) -> IPAddress | None:
    """Parse the request's remote address, if Home Assistant provided one."""
    if request.remote is None:
        return None

    try:
        return _normalize_remote_addr(ip_address(request.remote))
    except ValueError:
        _LOGGER.debug(
            "Ignoring invalid remote address from request: %s", request.remote
        )
        return None


def _request_log_details(request: Request) -> tuple[str, str | None]:
    """Keep credentials in query strings and control characters out of logs."""
    path = str(getattr(request, "path", "") or request.rel_url)
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = "".join(char for char in path if char.isprintable())[:512]
    raw_agent = request.headers.get("user-agent")
    agent = (
        "".join(char for char in raw_agent if char.isprintable())[:256]
        if raw_agent is not None
        else None
    )
    return path, agent


async def _async_handle_standard_wrong_login(request: Request) -> None:
    """Process failed logins that may become automatic exact bans."""
    hass = request.app[KEY_HASS]
    remote_addr = _request_remote_ip(request)
    if remote_addr is not None:
        lookup = getattr(request.app.get(KEY_BAN_MANAGER), "ip_bans_lookup", None)
        record_activity(
            hass,
            source="home_assistant",
            ip=str(remote_addr),
            method=str(getattr(request, "method", "") or ""),
            path=str(getattr(request, "path", "") or ""),
            status=401,
            detail="Authentication failed",
            verified_link=(
                isinstance(lookup, NetworkAwareBanLookup)
                and lookup.default_deny_enabled
                and lookup.nabu_casa_default_deny_exception
                and _current_request_has_verified_link_certificate()
            ),
        )
    if remote_addr is not None:
        regional_threshold = regional_login_threshold_for_ip(hass, remote_addr)
        if regional_threshold is not None:
            await _async_handle_regional_wrong_login(
                request, remote_addr, regional_threshold
            )
            return

    await _ORIGINAL_PROCESS_WRONG_LOGIN(request)
    if remote_addr is not None and notifications_enabled(hass):
        from homeassistant.components import persistent_notification

        notification = persistent_notification._async_get_or_create_notifications(
            hass
        ).get(
            NOTIFICATION_ID_LOGIN
        )  # noqa: SLF001
        message = (
            notification["message"]
            if notification is not None
            else (
                "Login attempt or request with invalid authentication from "
                f"{remote_addr}. See the log for details."
            )
        )
        record_login_failed(hass, str(remote_addr), message=message)
    _handle_http_notifications(hass)
    _schedule_http_notification_rewrite(hass)


async def _async_handle_regional_wrong_login(
    request: Request, remote_addr: IPAddress, threshold: int
) -> None:
    """Process a failed login using a matching regional threshold override."""
    from homeassistant.components import persistent_notification

    hass = request.app[KEY_HASS]
    await _async_apply_regional_threshold(request, remote_addr, threshold)
    remote_host = await async_reverse_dns_name(hass, remote_addr)
    remote_display = format_remote_display(remote_host, remote_addr)
    base_msg = (
        "Login attempt or request with invalid authentication from"
        f" {remote_display}."
    )
    request_path, user_agent = _request_log_details(request)
    logging.getLogger("homeassistant.components.http.ban").warning(
        "%s Requested URL: '%s'. (%s)", base_msg, request_path, user_agent
    )
    if notifications_enabled(hass):
        record_login_failed(
            hass,
            str(remote_addr),
            message=f"{base_msg} See the log for details.",
        )
    persistent_notification.async_create(
        hass,
        f"{base_msg} See the log for details.",
        "Login attempt failed",
        NOTIFICATION_ID_LOGIN,
    )

    _handle_http_notifications(hass)
    _schedule_http_notification_rewrite(hass)


async def _async_apply_regional_threshold(
    request: Request, remote_addr: IPAddress, threshold: int
) -> None:
    """Commit enforcement before waiting for cosmetic DNS enrichment."""
    from homeassistant.components import persistent_notification

    hass = request.app[KEY_HASS]
    if KEY_BAN_MANAGER not in request.app or threshold < 1:
        return

    attempts = request.app[KEY_FAILED_LOGIN_ATTEMPTS]
    attempts[remote_addr] += 1
    if attempts[remote_addr] >= threshold and not _is_allowed(
        remote_addr, request.app.get(KEY_INTERNAL_BYPASS_NETWORKS, ())
    ):
        ban_manager = request.app[KEY_BAN_MANAGER]
        already_banned = remote_addr in ban_manager.ip_bans_lookup
        threshold_token = _ACTIVE_LOGIN_THRESHOLD.set(threshold)
        try:
            await ban_manager.async_add_ban(remote_addr)
        finally:
            _ACTIVE_LOGIN_THRESHOLD.reset(threshold_token)
        if not already_banned:
            persistent_notification.async_create(
                hass,
                f"Too many login attempts from {remote_addr}",
                "Banning IP address",
                NOTIFICATION_ID_BAN,
            )


async def _allowlist_process_wrong_login(request: Request) -> None:
    """Process failed logins while preventing allowlisted addresses from bans."""
    try:
        async with runtime_operation(request.app[KEY_HASS]):
            await _async_process_wrong_login_owned(request)
    except RuntimeClosingError:
        raise HTTPServiceUnavailable(
            text="IP Ban Manager is temporarily unavailable. Try again shortly."
        ) from None


async def _async_process_wrong_login_owned(request: Request) -> None:
    """Keep the active login handler within its owning Python generation."""
    allowlist = request.app.get(KEY_ALLOWLIST, ())
    remote_addr = _request_remote_ip(request)
    hass = request.app[KEY_HASS]

    if remote_addr is None or not _is_allowed(remote_addr, allowlist):
        await _async_handle_standard_wrong_login(request)
        return

    if allowlisted_logins_can_ban(hass):
        await _async_handle_standard_wrong_login(request)
        return

    await _process_allowlisted_wrong_login(request, remote_addr)
    _LOGGER.info(
        "Allowlisted address %s failed authentication but was not banned",
        remote_addr,
    )


async def _process_allowlisted_wrong_login(
    request: Request, remote_addr: IPAddress
) -> None:
    """Record an allowlisted failed login without letting it become a ban."""
    hass = request.app[KEY_HASS]
    record_activity(
        hass,
        source="home_assistant",
        ip=str(remote_addr),
        method=str(getattr(request, "method", "") or ""),
        path=str(getattr(request, "path", "") or ""),
        status=401,
        detail="Allowlisted authentication failed",
    )
    threshold = effective_login_threshold_for_ip(hass, remote_addr)
    if KEY_BAN_MANAGER in request.app and threshold >= 1:
        request.app[KEY_FAILED_LOGIN_ATTEMPTS][remote_addr] += 1
    remote_host = await async_reverse_dns_name(hass, remote_addr)

    remote_display = format_remote_display(remote_host, remote_addr)
    base_msg = (
        "Login attempt or request with invalid authentication from"
        f" {remote_display}."
    )
    request_path, user_agent = _request_log_details(request)
    log_msg = f"{base_msg} Requested URL: '{request_path}'. ({user_agent})"
    notification_msg = f"{base_msg} See the log for details."

    logging.getLogger("homeassistant.components.http.ban").warning(log_msg)
    attempts = int(request.app[KEY_FAILED_LOGIN_ATTEMPTS].get(remote_addr, 0))
    if notifications_enabled(hass) and should_notify_allowlisted_login(
        hass, remote_addr, attempts
    ):
        record_login_failed(hass, str(remote_addr), message=notification_msg)

    create_allowlisted_login_notification(hass, remote_addr, notification_msg)


def install_wrong_login_patch() -> None:
    """Install the Home Assistant failed-login hook once."""
    assert_http_ban_hooks_available()
    if http_ban.process_wrong_login is not _allowlist_process_wrong_login:
        http_ban.process_wrong_login = _allowlist_process_wrong_login

    # Some Home Assistant auth modules import process_wrong_login directly during
    # startup. Patch those already-imported references too so their persistent
    # notifications go through the same branding and allowlist handling path.
    for module_name in (
        "homeassistant.components.auth.login_flow",
        "homeassistant.components.websocket_api.auth",
    ):
        module = sys.modules.get(module_name)
        if (
            module is not None
            and getattr(module, "process_wrong_login", None)
            is not _allowlist_process_wrong_login
        ):
            setattr(module, "process_wrong_login", _allowlist_process_wrong_login)


def install_add_ban_patch(hass: HomeAssistant, ban_manager: IpBanManager) -> None:
    """Install the IP ban hook for this Home Assistant app once."""
    app = hass.http.app
    app.setdefault(KEY_ORIGINAL_ADD_BAN, ban_manager.async_add_ban)

    async def add_exact_ban(remote_addr: IPAddress) -> None:
        with exact_ban_membership():
            await app[KEY_ORIGINAL_ADD_BAN](remote_addr)

    async def allowlist_async_add_ban(remote_addr: IPAddress) -> None:
        remote_addr = _normalize_remote_addr(remote_addr)
        async with ban_file_lock(hass):
            if _is_allowed(remote_addr, app.get(KEY_INTERNAL_BYPASS_NETWORKS, ())):
                _LOGGER.info(
                    "Not adding %s to ban list, as it's a Home Assistant internal address",
                    remote_addr,
                )
                return

            allowlist = app.get(KEY_ALLOWLIST, ())
            if _is_allowed(remote_addr, allowlist) and not allowlisted_logins_can_ban(
                hass
            ):
                _LOGGER.info(
                    "Not adding %s to ban list, as it's in the allowlist",
                    remote_addr,
                )
                return

            active_ban_manager = app.get(KEY_BAN_MANAGER)
            already_banned = active_ban_manager is not None and (
                dict.__contains__(active_ban_manager.ip_bans_lookup, remote_addr)
                or dict.__contains__(
                    active_ban_manager.ip_bans_lookup,
                    _normalize_remote_addr(remote_addr),
                )
            )
            if already_banned:
                await add_exact_ban(remote_addr)
                return

            _LOGGER.info("Banning IP %s", remote_addr)
            should_record_threshold = current_mutation_source() == SOURCE_AUTO
            threshold = _ACTIVE_LOGIN_THRESHOLD.get()
            if threshold is None:
                threshold = effective_login_threshold_for_ip(hass, remote_addr)
            attempts = int(app[KEY_FAILED_LOGIN_ATTEMPTS].get(remote_addr, 0))
            await add_exact_ban(remote_addr)
            if should_record_threshold and threshold >= 1 and attempts >= threshold:
                record_login_threshold_reached(
                    hass,
                    str(remote_addr),
                    attempts=attempts,
                    threshold=threshold,
                )
            record_ip_banned(hass, str(remote_addr))

    ban_manager.async_add_ban = allowlist_async_add_ban  # type: ignore[method-assign]


def install_load_bans_patch(hass: HomeAssistant, ban_manager: IpBanManager) -> None:
    """Keep managed network blocks applied after Home Assistant reloads bans."""
    app = hass.http.app
    app.setdefault(KEY_ORIGINAL_LOAD_BANS, ban_manager.async_load)

    async def network_aware_async_load() -> None:
        async with ban_file_lock(hass):
            await app[KEY_ORIGINAL_LOAD_BANS]()
            entry = app.get(KEY_CONFIG_ENTRY)
            if entry is not None:
                apply_blocked_networks(hass, entry)

    ban_manager.async_load = network_aware_async_load  # type: ignore[method-assign]


def uninstall_patches(hass: HomeAssistant) -> None:
    """Restore Home Assistant internals patched by this integration."""
    app = hass.http.app

    if http_ban.process_wrong_login is _allowlist_process_wrong_login:
        http_ban.process_wrong_login = _ORIGINAL_PROCESS_WRONG_LOGIN

    for module_name in (
        "homeassistant.components.auth.login_flow",
        "homeassistant.components.websocket_api.auth",
    ):
        module = sys.modules.get(module_name)
        if (
            module is not None
            and getattr(module, "process_wrong_login", None)
            is _allowlist_process_wrong_login
        ):
            setattr(module, "process_wrong_login", _ORIGINAL_PROCESS_WRONG_LOGIN)

    original_add_ban = app.pop(KEY_ORIGINAL_ADD_BAN, None)
    original_load_bans = app.pop(KEY_ORIGINAL_LOAD_BANS, None)
    ban_manager = app.get(KEY_BAN_MANAGER)
    if original_add_ban is not None and ban_manager is not None:
        setattr(ban_manager, "async_add_ban", original_add_ban)
    if original_load_bans is not None and ban_manager is not None:
        setattr(ban_manager, "async_load", original_load_bans)

    if ban_manager is not None and isinstance(
        ban_manager.ip_bans_lookup, NetworkAwareBanLookup
    ):
        ban_manager.ip_bans_lookup = dict(ban_manager.ip_bans_lookup)
