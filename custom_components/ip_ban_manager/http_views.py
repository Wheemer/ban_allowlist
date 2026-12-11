"""HTTP API views used by the bundled IP Ban Manager panel."""

from __future__ import annotations

import asyncio
import hmac
from collections import deque
from ipaddress import ip_address
from time import monotonic

from aiohttp.web import Request, Response
from homeassistant.components.http import HomeAssistantView
from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.components.http.const import KEY_HASS, KEY_HASS_REFRESH_TOKEN_ID
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.http import current_request

from .activity import async_clear_history
from .audit import mutation_source, record_geoip_updated
from .backup import (
    async_export_config,
    async_import_config,
    async_import_config_from_yaml,
    config_download_payload,
)
from .ban_lookup import NetworkAwareBanLookup, _is_allowed, _normalize_remote_addr
from .ban_ops import async_add_ip_ban, async_remove_ip_ban
from .configuration_transaction import configuration_transaction
from .const import (
    ATTR_IP_ADDRESS,
    CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED,
    DOMAIN,
    SOURCE_PANEL,
)
from .entry_helpers import entry_default_deny_enabled, update_entry_options
from .geoip import async_download_geoip_database, async_warm_geoip_for_ip
from .health import async_update_health_issue
from .link_certificates import issue_link_certificate, link_certificate_setup_available
from .live_settings import async_require_saved_settings
from .metrics import metric_increment
from .network_policy import (
    async_add_allowlist_network,
    async_add_blocked_network,
    async_remove_allowlist_network,
    async_remove_blocked_network,
)
from .nginx_proxy_manager import (
    NPM_REGION_AUTH_PATH,
    NPM_REGION_AUTH_SECRET_KEY,
    async_connect_npm,
    async_disconnect_npm,
    async_enable_npm,
    async_select_npm_host,
    async_set_npm_device_exception,
    async_set_npm_mtls,
    async_sync_npm,
    entry_npm_config,
)
from .notifications import (
    ALLOWLISTED_LOGIN_SILENCE_URL,
    ATTR_NOTIFICATION_ID,
    PANEL_ACTION_SILENCE_ALLOWLISTED_LOGIN,
    PANEL_ACTION_UNSILENCE_ALLOWLISTED_LOGIN,
    dismiss_allowlisted_login_notifications,
    notification_action_response,
    silence_allowlisted_login_notifications,
)
from .npm_device_recognition import npm_device_is_enrolled
from .npm_device_registry import (
    NPM_DEVICE_EXPIRY,
    NPM_DEVICE_SERIAL,
    npm_device_inventory,
    record_npm_device,
    rename_npm_device,
)
from .npm_enrollment import npm_enrollment_record
from .npm_mtls import (
    KEY_NPM_MTLS,
    npm_request_has_pinned_proxy,
    npm_request_has_verified_client,
)
from .npm_wizard import NPM_LISTENER_PROOF
from .panel import (
    async_panel_payload,
    async_panel_set_options,
    panel_silence_allowlisted_login_notification,
    panel_unsilence_allowlisted_login_notification,
)
from .panel_assets import (
    PANEL_JS_PATH,
    PANEL_VERSIONED_JS_PATH,
    async_panel_js_response,
)
from .region_rules import entry_public_region_settings
from .runtime_lifecycle import RuntimeClosingError, runtime_operation
from .storage_keys import (
    KEY_CONFIG_ENTRY,
    KEY_GEOIP_READER,
    KEY_HTTP_VIEW_HANDLERS,
    KEY_HTTP_VIEWS,
)

_NPM_REGION_AUTH_CACHE_KEY = "ip_ban_manager_npm_region_auth_cache"
_NPM_REGION_AUTH_MISSES_KEY = "ip_ban_manager_npm_region_auth_misses"
_NPM_REGION_AUTH_CACHE_TTL = 5.0
_NPM_REGION_AUTH_CACHE_MAX_ENTRIES = 4096
_NPM_REGION_AUTH_MISS_WINDOW = 1.0
_NPM_REGION_AUTH_MAX_CACHE_MISSES = 20
_NPM_REGION_AUTH_MISS_MAX_ENTRIES = 4096


async def async_dispatch_http_view(
    view: HomeAssistantView, request: Request, handler_name: str
) -> Response:
    """Dispatch to the setup-installed handler, or refuse when unloaded."""
    hass = request.app[KEY_HASS]
    handlers = hass.data.get(KEY_HTTP_VIEW_HANDLERS)
    if not isinstance(handlers, dict):
        return http_view_not_loaded_response(view, handler_name)
    handler = handlers.get(handler_name)
    if not callable(handler):
        return http_view_not_loaded_response(view, handler_name)
    try:
        async with runtime_operation(hass):
            return await handler(view, request)
    except RuntimeClosingError:
        return view.json(
            {
                "ok": False,
                "error": "IP Ban Manager is temporarily unavailable. Try again shortly.",
            },
            status_code=503,
        )


def http_view_not_loaded_response(
    view: HomeAssistantView, handler_name: str
) -> Response:
    """Return a not-loaded response that matches each endpoint's style."""
    if handler_name.startswith("silence_"):
        return Response(text="IP Ban Manager is not loaded.", status=404)
    return view.json(
        {"ok": False, "error": "IP Ban Manager is not loaded."},
        status_code=404,
    )


async def async_handle_silence_get(
    view: HomeAssistantView, request: Request
) -> Response:
    """Reject GET to avoid CSRF via notification or cross-site image requests."""
    return view.json_message(
        "Use POST with an administrator session for this action.",
        405,
    )


async def async_handle_silence_post(
    view: HomeAssistantView, request: Request
) -> Response:
    """Silence allowlisted failed-login notifications for one IP or globally."""
    hass = request.app[KEY_HASS]
    entry = hass.http.app.get(KEY_CONFIG_ENTRY)
    if entry is None:
        return Response(text="IP Ban Manager is not loaded.", status=404)

    user = request.get("hass_user")
    if user is None or not user.is_admin or not user.is_active:
        return view.json_message("Administrator access is required.", 403)

    try:
        data = await request.json()
    except (TypeError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}

    query = getattr(request, "query", {})
    ip_address_value = data.get(ATTR_IP_ADDRESS) or query.get(ATTR_IP_ADDRESS)
    if ip_address_value:
        try:
            remote_addr = ip_address(str(ip_address_value))
        except ValueError:
            return Response(text="Invalid IP address.", status=400)

        notification_id = data.get(ATTR_NOTIFICATION_ID) or query.get(
            ATTR_NOTIFICATION_ID
        )
        async with configuration_transaction(hass):
            silence_allowlisted_login_notifications(
                hass,
                entry,
                remote_addr,
                notification_id if isinstance(notification_id, str) else None,
            )
        return notification_action_response()

    async with configuration_transaction(hass):
        update_entry_options(
            hass, **{CONF_ALLOWLISTED_LOGIN_NOTIFICATIONS_ENABLED: False}
        )
    dismiss_allowlisted_login_notifications(hass)
    return notification_action_response()


async def async_handle_status_get(
    view: HomeAssistantView, request: Request
) -> Response:
    """Return live status and persisted editable values."""
    hass = request.app[KEY_HASS]
    metric_increment(hass, "panel_api_calls")
    user = request.get("hass_user")
    if user is None or not user.is_admin or not user.is_active:
        metric_increment(hass, "panel_api_errors")
        return view.json(
            {"ok": False, "error": "Administrator access is required."},
            status_code=403,
        )

    entry = hass.http.app.get(KEY_CONFIG_ENTRY)
    if entry is None:
        metric_increment(hass, "panel_api_errors")
        return view.json(
            {"ok": False, "error": "IP Ban Manager is not loaded."},
            status_code=404,
        )

    language = request.query.get("language")
    payload = await async_panel_payload(
        hass, entry, language=language, initial=request.query.get("initial") == "1"
    )
    return view.json(payload)


async def async_handle_npm_region_authorize_get(
    view: HomeAssistantView, request: Request
) -> Response:
    """Authorize an NPM auth subrequest against the live HA network policy."""
    hass = request.app[KEY_HASS]
    entry = hass.http.app.get(KEY_CONFIG_ENTRY)
    if entry is None:
        return Response(status=503)

    expected = str(
        entry_npm_config(entry).get(NPM_REGION_AUTH_SECRET_KEY) or ""
    ).strip()
    supplied = request.headers.get("X-IP-Ban-Manager-Secret", "")
    if not expected or not hmac.compare_digest(supplied, expected):
        return Response(status=403)

    probe = request.headers.get("X-IP-Ban-Manager-Listener-Probe")
    if probe:
        config = entry_npm_config(entry)
        settings = config.get(KEY_NPM_MTLS)
        if (
            isinstance(settings, dict)
            and config.get("enabled") is True
            and settings.get("host_id") == config.get("proxy_host_id")
            and settings.get("exception_enabled") is False
            and settings.get("listener_probe") == probe
            and npm_request_has_pinned_proxy(request, settings)
        ):
            hass.data[NPM_LISTENER_PROOF] = (probe, monotonic())
            return Response(status=204, headers={"Cache-Control": "no-store"})
        return Response(status=403)

    raw_client_ip = request.headers.get("X-IP-Ban-Manager-Client-IP", "")
    try:
        client_ip = _normalize_remote_addr(ip_address(raw_client_ip))
    except ValueError:
        return Response(status=400)

    ban_manager = hass.http.app.get(KEY_BAN_MANAGER)
    lookup = getattr(ban_manager, "ip_bans_lookup", None)
    if not isinstance(lookup, NetworkAwareBanLookup):
        return Response(status=503)

    now = monotonic()
    policy = (
        lookup,
        lookup.allowlist,
        lookup.blocked_networks,
        lookup.default_deny_enabled,
        lookup.internal_bypass_networks,
        lookup.geoip_access_allowed,
        hass.http.app.get(KEY_GEOIP_READER),
        dict.__contains__(lookup, client_ip),
        npm_request_has_verified_client(request),
    )
    cache = hass.data.setdefault(_NPM_REGION_AUTH_CACHE_KEY, {})
    cached = cache.get(client_ip)
    if (
        isinstance(cached, tuple)
        and cached[0] == policy
        and now - cached[1] <= _NPM_REGION_AUTH_CACHE_TTL
    ):
        return Response(status=403 if cached[2] else 204)

    misses = hass.data.setdefault(_NPM_REGION_AUTH_MISSES_KEY, {})
    if len(misses) >= _NPM_REGION_AUTH_MISS_MAX_ENTRIES and client_ip not in misses:
        stale = [
            address
            for address, values in misses.items()
            if not values or now - values[-1] > _NPM_REGION_AUTH_MISS_WINDOW
        ]
        for address in stale[: max(1, len(stale) // 2)]:
            misses.pop(address, None)
        if len(misses) >= _NPM_REGION_AUTH_MISS_MAX_ENTRIES:
            misses.pop(next(iter(misses)), None)
    client_misses = misses.setdefault(client_ip, deque())
    while client_misses and now - client_misses[0] > _NPM_REGION_AUTH_MISS_WINDOW:
        client_misses.popleft()
    if len(client_misses) >= _NPM_REGION_AUTH_MAX_CACHE_MISSES:
        # NGINX auth_request accepts a denial, but treats 429 as a proxy error.
        metric_increment(hass, "npm_region_auth_throttled")
        return Response(status=403)
    client_misses.append(now)

    if (
        lookup.geoip_access_allowed is not None
        and not dict.__contains__(lookup, client_ip)
        and not _is_allowed(client_ip, lookup.allowlist)
        and not _is_allowed(client_ip, lookup.blocked_networks)
        and not _is_allowed(client_ip, lookup.internal_bypass_networks)
        and not await async_warm_geoip_for_ip(hass, client_ip)
    ):
        metric_increment(hass, "npm_region_auth_throttled")
        return Response(status=403)
    request_token = current_request.set(request)
    try:
        blocked = lookup.is_blocked(client_ip, allow_nabu_casa_exception=False)
    finally:
        current_request.reset(request_token)
    if len(cache) >= _NPM_REGION_AUTH_CACHE_MAX_ENTRIES:
        expired = [
            address
            for address, value in cache.items()
            if not isinstance(value, tuple)
            or value[0] != policy
            or now - value[1] > _NPM_REGION_AUTH_CACHE_TTL
        ]
        for address in expired[: max(1, len(expired) // 2)]:
            cache.pop(address, None)
        if len(cache) >= _NPM_REGION_AUTH_CACHE_MAX_ENTRIES:
            cache.pop(next(iter(cache)), None)
    cache[client_ip] = (policy, now, blocked)
    return Response(status=403 if blocked else 204)


async def _async_manage_public_region(
    hass: HomeAssistant,
    action: str,
    value: str,
    data: dict[str, object],
    *,
    client_address: str | None = None,
) -> None:
    """Read and update region rules within one configuration transaction."""
    from .configuration_transaction import configuration_transaction
    from .panel import _async_panel_set_options

    async with configuration_transaction(hass):
        region_options = entry_public_region_settings(
            hass, hass.http.app[KEY_CONFIG_ENTRY]
        )
        thresholds = region_options["public_region_rules"]
        region = value.upper()
        if action == "remove_public_region":
            if (
                region_options["public_region_enabled"]
                and region in thresholds
                and len(thresholds) == 1
            ):
                raise HomeAssistantError(
                    "Turn off Public Region Lock and apply before removing the last region."
                )
            thresholds.pop(region, None)
        else:
            threshold = data.get("threshold")
            if type(threshold) is not int or not 0 <= threshold <= 100:
                raise HomeAssistantError("Enter a whole number from 0 to 100.")
            original = data.get("original_region")
            if original is not None:
                if not isinstance(original, str) or original.upper() not in thresholds:
                    raise HomeAssistantError(
                        "This region changed. Reload the panel and try again."
                    )
                original = original.upper()
                if original != region and region in thresholds:
                    raise HomeAssistantError(
                        "That region already exists. Edit its row instead."
                    )
                thresholds.pop(original)
            country = region.split("-")[0]
            overlaps = [
                key
                for key in thresholds
                if (key == country if "-" in region else key.startswith(f"{country}-"))
            ]
            replacements = data.get("replace_regions", [])
            if (
                not isinstance(replacements, list)
                or any(not isinstance(key, str) for key in replacements)
                or sorted(replacements) != sorted(overlaps)
                or (overlaps and data.get("confirmed") is not True)
            ):
                raise HomeAssistantError(
                    "The country or province rules changed. Review and confirm the replacement."
                )
            for key in overlaps:
                thresholds.pop(key)
            thresholds[region] = threshold
        await _async_panel_set_options(
            hass,
            {**region_options, "confirmed": data.get("confirmed")},
            client_address=client_address,
        )


async def async_handle_manage_post(
    view: HomeAssistantView, request: Request
) -> Response:
    """Apply one validated panel action."""
    hass = request.app[KEY_HASS]
    metric_increment(hass, "panel_api_calls")
    user = request.get("hass_user")
    if user is None or not user.is_admin or not user.is_active:
        metric_increment(hass, "panel_api_errors")
        return view.json(
            {"ok": False, "error": "Administrator access is required."},
            status_code=403,
        )

    try:
        data = await request.json()
    except ValueError:
        metric_increment(hass, "panel_api_errors")
        return view.json(
            {"ok": False, "error": "Expected JSON request body."},
            status_code=400,
        )

    if not isinstance(data, dict):
        return view.json(
            {"ok": False, "error": "Expected a JSON object."}, status_code=400
        )
    if hass.http.app.get(KEY_CONFIG_ENTRY) is None:
        return view.json(
            {"ok": False, "error": "IP Ban Manager is not loaded."}, status_code=404
        )
    action = data.get("action")
    value = str(data.get("value", "")).strip()
    download: dict[str, str] | None = None

    try:
        if action == "npm_verify_device_certificate":
            config = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
            settings = config.get(KEY_NPM_MTLS)
            verified = npm_request_has_verified_client(request)
            through_npm = isinstance(settings, dict) and npm_request_has_pinned_proxy(
                request, settings
            )
            already_set_up = verified
            login_id = request.get(KEY_HASS_REFRESH_TOKEN_ID)
            if (
                isinstance(login_id, str)
                and isinstance(settings, dict)
                and settings.get("host_id") == config.get("proxy_host_id")
                and isinstance(setup_id := settings.get("listener_probe"), str)
            ):
                try:
                    already_set_up = await hass.async_add_executor_job(
                        npm_device_is_enrolled,
                        hass.config.config_dir,
                        user.id,
                        login_id,
                        setup_id,
                        verified,
                    )
                    if verified:
                        agent = request.headers.get("User-Agent", "")
                        label = (
                            "Android device"
                            if "Android" in agent
                            else (
                                "iPhone"
                                if "iPhone" in agent
                                else "iPad" if "iPad" in agent else "Client device"
                            )
                        )
                        await hass.async_add_executor_job(
                            _record_verified_npm_device,
                            hass.config.config_dir,
                            setup_id,
                            label,
                            request.headers.get(NPM_DEVICE_SERIAL, ""),
                            request.headers.get(NPM_DEVICE_EXPIRY, ""),
                            agent,
                            request.remote or "",
                        )
                except OSError as err:
                    raise HomeAssistantError(
                        "Could not remember this device's setup."
                    ) from err
            response = view.json(
                {
                    "ok": True,
                    "verified": verified,
                    "through_npm": through_npm,
                    "already_set_up": already_set_up,
                }
            )
            response.headers["Cache-Control"] = "no-store"
            return response
        if action in {"npm_prepare_certificate", "npm_issue_device_certificate"}:
            enrollment_id = data.get("enrollment_id")
            if (
                not isinstance(enrollment_id, str)
                or len(enrollment_id) != 36
                or any(char not in "0123456789abcdef-" for char in enrollment_id)
            ):
                raise HomeAssistantError(
                    "Open the certificate wizard to start enrollment."
                )
            lock = hass.data.setdefault(
                "ip_ban_manager_npm_enrollment_lock", asyncio.Lock()
            )
            async with lock:
                config = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
                raw_settings = config.get(KEY_NPM_MTLS)
                settings = raw_settings if isinstance(raw_settings, dict) else {}
                host_id = config.get("proxy_host_id")
                if not config.get("enabled") or type(host_id) is not int:
                    raise HomeAssistantError("Connect Nginx Proxy Manager first.")
                record_args = (hass.config.config_dir, host_id, user.id, enrollment_id)
                credential = await hass.async_add_executor_job(
                    npm_enrollment_record, *record_args
                )
                if credential is None:
                    legacy = hass.data.get("ip_ban_manager_npm_enrollments", {}).get(
                        (user.id, enrollment_id)
                    )
                    if legacy and settings.get("host_id") == host_id:
                        credential = await hass.async_add_executor_job(
                            npm_enrollment_record, *record_args, legacy[1]
                        )
                if credential is None and data.get("resume_only") is not True:
                    if npm_request_has_verified_client(request):
                        raise HomeAssistantError(
                            "This connection already has a valid device certificate."
                        )
                    if action == "npm_prepare_certificate":
                        async with configuration_transaction(hass):
                            credential = await async_set_npm_mtls(
                                hass, None, prepare_wizard=True
                            )
                    elif settings.get("host_id") == host_id and (
                        settings.get("wizard_peer_ca") or settings.get("listener_probe")
                    ):
                        credential = await hass.async_add_executor_job(
                            issue_link_certificate,
                            hass.config.config_dir,
                            f"npm_device_{host_id}",
                            "NPM device",
                        )
                    else:
                        raise HomeAssistantError(
                            "Set up NPM client certificates first."
                        )
                    if credential:
                        credential = await hass.async_add_executor_job(
                            npm_enrollment_record, *record_args, credential
                        )
                        current = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
                        current_mtls = current.get(KEY_NPM_MTLS)
                        if (
                            credential
                            and isinstance(current_mtls, dict)
                            and isinstance(
                                inventory_id := current_mtls.get("listener_probe"), str
                            )
                        ):
                            await hass.async_add_executor_job(
                                _record_downloaded_npm_device,
                                hass.config.config_dir,
                                inventory_id,
                                credential,
                            )
            response = view.json(
                credential if credential is not None else {"ok": True, "expired": True}
            )
            response.headers["Cache-Control"] = "no-store"
            return response
        if action == "issue_link_certificate":
            if not link_certificate_setup_available(hass):
                raise HomeAssistantError(
                    "Home Assistant Link remote access and client certificate support are required."
                )
            try:
                credential = await hass.async_add_executor_job(
                    issue_link_certificate, hass.config.config_dir
                )
            except (OSError, ValueError) as err:
                raise HomeAssistantError(
                    "Could not prepare Link certificates. Check the existing certificate files."
                ) from err
            response = view.json(credential)
            response.headers["Cache-Control"] = "no-store"
            return response
        if action == "add_allowlist":
            await async_add_allowlist_network(hass, value, SOURCE_PANEL)
        elif action == "remove_allowlist":
            await async_remove_allowlist_network(hass, value, SOURCE_PANEL)
        elif action == "add_ban":
            with mutation_source(SOURCE_PANEL):
                await async_add_ip_ban(hass, value)
        elif action == "remove_ban":
            await async_remove_ip_ban(hass, value, SOURCE_PANEL)
        elif action == "add_blocked_network":
            await async_add_blocked_network(hass, value, SOURCE_PANEL)
        elif action == "remove_blocked_network":
            await async_remove_blocked_network(hass, value, SOURCE_PANEL)
        elif action == "set_options":
            await async_panel_set_options(
                hass,
                data.get("options", {}),
                client_address=getattr(request, "remote", None),
            )
        elif action in {"set_public_region", "remove_public_region"}:
            await _async_manage_public_region(
                hass,
                action,
                value,
                data,
                client_address=getattr(request, "remote", None),
            )
        elif action == "update_geoip":
            await async_download_geoip_database(hass)
            record_geoip_updated(hass, SOURCE_PANEL)
        elif action == "export_config":
            await async_export_config(hass)
        elif action == "import_config":
            await async_import_config(hass)
        elif action == "download_config":
            download = config_download_payload(hass)
        elif action == "upload_config":
            content = data.get("content")
            if not isinstance(content, str) or not content.strip():
                raise HomeAssistantError(
                    "Backup upload must include YAML file content."
                )
            await async_import_config_from_yaml(hass, content)
        elif action == "clear_activity_history":
            await async_clear_history(hass)
        elif action == "npm_connect":
            await async_connect_npm(
                hass,
                data.get("base_url"),
                data.get("identity"),
                data.get("secret"),
            )
        elif action == "npm_select_host":
            await async_select_npm_host(hass, data.get("host_id"))
        elif action == "npm_enable":
            origin = data.get("ha_origin")
            if origin is not None and not isinstance(origin, str):
                raise HomeAssistantError("Home Assistant origin must be a URL string.")
            await async_enable_npm(hass, ha_origin=origin)
        elif action == "npm_rename_device":
            config = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
            settings = config.get(KEY_NPM_MTLS)
            name = data.get("name")
            if (
                not isinstance(name, str)
                or len(name.strip()) > 64
                or not isinstance(settings, dict)
                or not isinstance(setup_id := settings.get("listener_probe"), str)
            ):
                raise HomeAssistantError("Invalid device name.")
            if not await hass.async_add_executor_job(
                rename_npm_device,
                hass.config.config_dir,
                setup_id,
                value.lower().lstrip("0"),
                name.strip(),
            ):
                raise HomeAssistantError("This device certificate was not found.")
        elif action == "npm_device_exception":
            config = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
            settings = config.get(KEY_NPM_MTLS)
            enabled = data.get("enabled")
            if (
                not isinstance(enabled, bool)
                or not isinstance(settings, dict)
                or not isinstance(setup_id := settings.get("listener_probe"), str)
            ):
                raise HomeAssistantError("Invalid device certificate settings.")
            serial = value.lower().lstrip("0")
            devices = await hass.async_add_executor_job(
                npm_device_inventory, hass.config.config_dir, setup_id
            )
            if not any(device.get("serial") == serial for device in devices):
                raise HomeAssistantError("This device certificate was not found.")
            if not enabled and entry_default_deny_enabled(
                request.app[KEY_CONFIG_ENTRY]
            ):
                lookup = getattr(
                    request.app.get(KEY_BAN_MANAGER), "ip_bans_lookup", None
                )
                if (
                    not isinstance(lookup, NetworkAwareBanLookup)
                    or not request.remote
                    or not _is_allowed(
                        _normalize_remote_addr(ip_address(request.remote)),
                        lookup.allowlist,
                    )
                ):
                    raise HomeAssistantError(
                        "Turn off this device's exception from an allowed IP."
                    )
            async with configuration_transaction(hass):
                await async_set_npm_device_exception(hass, serial, enabled)
        elif action == "npm_client_certificates":
            cert_options = data.get("client_certificates")
            config = entry_npm_config(request.app[KEY_CONFIG_ENTRY])
            raw_existing = config.get(KEY_NPM_MTLS)
            existing = raw_existing if isinstance(raw_existing, dict) else {}
            if cert_options is not None and (nonce := existing.get("listener_probe")):
                proof = hass.data.get(NPM_LISTENER_PROOF)
                if (
                    cert_options != {}
                    or not proof
                    or proof[0] != nonce
                    or monotonic() - proof[1] > 60
                ):
                    raise HomeAssistantError(
                        "Verify the separate HTTPS listener through the selected NPM host first."
                    )
            elif cert_options is not None and existing.get("wizard_peer_ca"):
                from homeassistant.components.http.config import (  # type: ignore[import-not-found]
                    async_get_and_load_store,
                )

                store = await async_get_and_load_store(hass)
                if (
                    cert_options != {}
                    or store.pending is not None
                    or getattr(hass.http, "ssl_peer_certificate", None)
                    != existing["wizard_peer_ca"]
                    or not npm_request_has_pinned_proxy(request, existing)
                ):
                    raise HomeAssistantError(
                        "Confirm the TLS change in Home Assistant and enable the "
                        "exception through the selected NPM proxy host."
                    )
            lookup = getattr(request.app.get(KEY_BAN_MANAGER), "ip_bans_lookup", None)
            if (
                isinstance(lookup, NetworkAwareBanLookup)
                and lookup.default_deny_enabled
                and npm_request_has_verified_client(request)
                and request.remote
                and not _is_allowed(
                    _normalize_remote_addr(ip_address(request.remote)), lookup.allowlist
                )
            ):
                raise HomeAssistantError(
                    "Change NPM client certificate settings from an allowed IP "
                    "to avoid blocking your current connection."
                )
            async with configuration_transaction(hass):
                await async_set_npm_mtls(hass, cert_options)
            hass.data.pop(NPM_LISTENER_PROOF, None)
        elif action == "npm_sync":
            await async_sync_npm(hass)
        elif action == "npm_disconnect":
            await async_disconnect_npm(hass)
        elif action == PANEL_ACTION_SILENCE_ALLOWLISTED_LOGIN:
            async with configuration_transaction(hass):
                panel_silence_allowlisted_login_notification(
                    hass, value, data.get(ATTR_NOTIFICATION_ID)
                )
        elif action == PANEL_ACTION_UNSILENCE_ALLOWLISTED_LOGIN:
            async with configuration_transaction(hass):
                panel_unsilence_allowlisted_login_notification(hass, value)
        else:
            metric_increment(hass, "panel_api_errors")
            return view.json(
                {"ok": False, "error": "Unknown action."},
                status_code=400,
            )
        await async_require_saved_settings(hass)
    except (HomeAssistantError, ValueError) as err:
        metric_increment(hass, "panel_api_errors")
        return view.json({"ok": False, "error": str(err)}, status_code=400)

    await async_update_health_issue(hass)
    entry = hass.http.app.get(KEY_CONFIG_ENTRY)
    if entry is None:
        metric_increment(hass, "panel_api_errors")
        return view.json(
            {"ok": False, "error": "IP Ban Manager is not loaded."},
            status_code=404,
        )
    language = data.get("language") or request.query.get("language")
    payload = await async_panel_payload(hass, entry, language=language)
    if download is not None:
        payload["download"] = download
    return view.json(payload)


def _record_verified_npm_device(
    config_dir: str,
    setup_id: str,
    label: str,
    serial: str,
    expiry: str,
    agent: str,
    remote: str,
) -> None:
    record_npm_device(
        config_dir,
        setup_id,
        label,
        serial=serial,
        expires=expiry,
        agent=agent,
        remote=remote,
    )


def _record_downloaded_npm_device(
    config_dir: str, setup_id: str, credential: dict[str, str]
) -> None:
    record_npm_device(config_dir, setup_id, "", download=credential)


class SilenceAllowlistedLoginNotificationsView(HomeAssistantView):
    """Admin-only POST endpoint for allowlisted-login notification silence actions."""

    name = "api:ip_ban_manager:silence_allowlisted_login_notifications"
    url = ALLOWLISTED_LOGIN_SILENCE_URL
    requires_auth = True

    async def get(self, request: Request) -> Response:
        """Dispatch silence GET through the reloadable handler table."""
        return await async_dispatch_http_view(self, request, "silence_get")

    async def post(self, request: Request) -> Response:
        """Dispatch silence POST through the reloadable handler table."""
        return await async_dispatch_http_view(self, request, "silence_post")


class IPBanManagerPanelView(HomeAssistantView):
    """Serve the bundled panel script with the installed version injected."""

    name = "api:ip_ban_manager:panel_js"
    url = PANEL_JS_PATH
    requires_auth = False

    async def get(self, request: Request) -> Response:
        """Return panel.js with the manifest version baked into the header."""
        hass = request.app[KEY_HASS]
        return await async_panel_js_response(hass)


class IPBanManagerVersionedPanelView(HomeAssistantView):
    """Serve distinct build filenames without accumulating generated copies."""

    name = "api:ip_ban_manager:versioned_panel_js"
    url = PANEL_VERSIONED_JS_PATH
    requires_auth = False

    async def get(self, request: Request, asset: str) -> Response:
        """Serve only the currently installed asset identity."""
        return await async_panel_js_response(request.app[KEY_HASS], asset)


class IPBanManagerStatusView(HomeAssistantView):
    """Return live IP Ban Manager state for the bundled panel."""

    name = "api:ip_ban_manager:status"
    url = f"/api/{DOMAIN}/status"

    async def get(self, request: Request) -> Response:
        """Dispatch status GET through the reloadable handler table."""
        return await async_dispatch_http_view(self, request, "status_get")


class IPBanManagerNpmRegionAuthorizeView(HomeAssistantView):
    """Authorize NPM's internal region-protection subrequests."""

    name = "api:ip_ban_manager:npm_region_authorize"
    url = NPM_REGION_AUTH_PATH
    requires_auth = False

    async def get(self, request: Request) -> Response:
        """Dispatch the internal NPM authorization check."""
        return await async_dispatch_http_view(
            self, request, "async_handle_npm_region_authorize_get"
        )


class IPBanManagerManageView(HomeAssistantView):
    """Apply live IP Ban Manager changes from the bundled panel."""

    name = "api:ip_ban_manager:manage"
    url = f"/api/{DOMAIN}/manage"

    async def post(self, request: Request) -> Response:
        """Dispatch manage POST through the reloadable handler table."""
        return await async_dispatch_http_view(self, request, "manage_post")


def integration_view_urls() -> set[str]:
    """Return the HTTP paths owned by IP Ban Manager."""
    return {
        url
        for url in (
            SilenceAllowlistedLoginNotificationsView.url,
            IPBanManagerPanelView.url,
            IPBanManagerVersionedPanelView.url,
            IPBanManagerStatusView.url,
            IPBanManagerNpmRegionAuthorizeView.url,
            IPBanManagerManageView.url,
        )
        if url
    }


def registered_integration_view_urls(hass: HomeAssistant) -> set[str]:
    """Return integration view paths already registered on the HTTP router."""
    owned_urls = integration_view_urls()
    registered_urls = set()
    for route in hass.http.app.router.routes():
        resource = route.resource
        if resource is None:
            continue
        canonical = resource.canonical
        if canonical in owned_urls:
            registered_urls.add(canonical)
    return registered_urls


def http_route_registered(hass: HomeAssistant, url: str) -> bool:
    """Return whether a URL path already has an HTTP route."""
    for route in hass.http.app.router.routes():
        resource = route.resource
        if resource is not None and resource.canonical == url:
            return True
    return False


def install_http_view_handlers(hass: HomeAssistant) -> None:
    """Install the live HTTP handlers used by process-lifetime view routes."""
    hass.data[KEY_HTTP_VIEW_HANDLERS] = {
        "silence_get": async_handle_silence_get,
        "silence_post": async_handle_silence_post,
        "status_get": async_handle_status_get,
        "async_handle_npm_region_authorize_get": (
            async_handle_npm_region_authorize_get
        ),
        "manage_post": async_handle_manage_post,
    }


def register_http_views(hass: HomeAssistant) -> None:
    """Register HTTP API views once and bind reloadable handlers on each setup."""
    install_http_view_handlers(hass)
    views = (
        SilenceAllowlistedLoginNotificationsView(),
        IPBanManagerPanelView(),
        IPBanManagerVersionedPanelView(),
        IPBanManagerStatusView(),
        IPBanManagerNpmRegionAuthorizeView(),
        IPBanManagerManageView(),
    )
    registered_urls = registered_integration_view_urls(hass)
    for view in views:
        if view.url in registered_urls:
            continue
        hass.http.register_view(view)
    hass.data[KEY_HTTP_VIEWS] = views


def unregister_http_views(hass: HomeAssistant) -> None:
    """Detach live handlers; sticky HA routes stay but refuse requests."""
    hass.data.pop(KEY_HTTP_VIEW_HANDLERS, None)
    hass.data.pop(KEY_HTTP_VIEWS, None)
