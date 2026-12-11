"""Allowlist, blocked-network, and default-deny policy operations."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network

from homeassistant.components.http.ban import (
    KEY_BAN_MANAGER,
    KEY_LOGIN_THRESHOLD,
    NOTIFICATION_ID_BAN,
    NOTIFICATION_ID_LOGIN,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers.http import current_request

from .activity import record_activity
from .audit import (
    record_allowlist_network_added,
    record_allowlist_network_removed,
    record_blocked_network_added,
    record_blocked_network_removed,
)
from .ban_lookup import (
    BlockedRequestObserver,
    NetworkAwareBanLookup,
    _supervisor_internal_networks,
    protected_callback_path,
)
from .ban_ops import ban_manager
from .blocked_request_log import clear_blocked_request_log_state, log_blocked_request
from .companion_name import companion_name_observer
from .configuration_transaction import configuration_transaction
from .const import (
    ALLOWED_REGION_ANYWHERE,
    ATTR_NETWORK,
    ATTR_SOURCE,
    CONF_ALLOWLIST_ENTRY_META,
    CONF_BLOCKED_NETWORK_ENTRY_META,
    CONF_BLOCKED_NETWORKS,
    CONF_IP_ADDRESSES,
    CONF_IPV6_LOCAL_DEFAULTS_MIGRATED,
    CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION,
    DOMAIN,
    SOURCE_DETECTED,
    SOURCE_PANEL,
    SOURCE_SERVICE,
)
from .dns_allowlist import async_refresh_dns_allowlist
from .entry_helpers import (
    effective_login_threshold,
    entry_allowed_region_country,
    entry_allowed_region_mode,
    entry_allowed_region_subdivision,
    entry_ban_notifications_enabled,
    entry_blocked_networks,
    entry_blocked_request_logging_enabled,
    entry_default_deny_enabled,
    entry_ip_addresses,
    native_ip_banning_enabled,
    parse_allowlist,
    parse_blocked_networks,
    update_entry_options,
)
from .entry_meta import (
    entry_allowlist_meta,
    entry_blocked_network_meta,
    sync_network_list_meta,
)
from .geoip import geoip_region_allows_ip, geoip_regions_allow_ip
from .internal_networks import (
    async_home_assistant_allowlist_safe_defaults,
    async_home_assistant_internal_allowlist_networks,
    async_home_assistant_self_networks,
)
from .ip_utils import (
    is_allowlist_hostname,
    normalize_allowlist_entry,
    parse_allowlist_network,
)
from .region_rules import entry_public_region_settings, has_public_region_settings
from .runtime_options import entry_callback_route_protection_enabled
from .storage_keys import (
    KEY_ALLOWLIST,
    KEY_BLOCKED_NETWORKS,
    KEY_CONFIG_ENTRY,
    KEY_DEFAULT_DENY,
    KEY_INTERNAL_BYPASS_NETWORKS,
    KEY_ORIGINAL_LOGIN_THRESHOLD,
    IPAddress,
    IPNetwork,
)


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


async def async_update_internal_bypass_networks(hass: HomeAssistant) -> None:
    """Refresh exact Home Assistant self-addresses protected from managed rules."""
    networks = await async_home_assistant_self_networks(hass)
    hass.http.app[KEY_INTERNAL_BYPASS_NETWORKS] = networks

    try:
        lookup = hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    except KeyError:
        return

    if isinstance(lookup, NetworkAwareBanLookup):
        lookup.internal_bypass_networks = networks


def _network_is_covered(network: IPNetwork, allowed: IPNetwork) -> bool:
    """Compare subnets without mixing address families."""
    if isinstance(network, IPv4Network) and isinstance(allowed, IPv4Network):
        return network.subnet_of(allowed)
    if isinstance(network, IPv6Network) and isinstance(allowed, IPv6Network):
        return network.subnet_of(allowed)
    return False


async def async_sync_detected_allowlist_defaults(hass: HomeAssistant) -> None:
    """Sync internal defaults and migrate legacy link-local trust once."""
    await _async_sync_detected_allowlist_defaults(hass)
    migrate_ipv6_loopback_default(hass)


async def _async_sync_detected_allowlist_defaults(hass: HomeAssistant) -> None:
    entry = _config_entry(hass)
    current = entry_ip_addresses(entry)
    current_networks = {
        parse_allowlist_network(network)
        for network in current
        if not is_allowlist_hostname(network)
    }
    if parse_allowlist_network("127.0.0.1") not in current_networks:
        return

    safe_defaults = await async_home_assistant_allowlist_safe_defaults(hass)
    internal_defaults = await async_home_assistant_internal_allowlist_networks(hass)
    internal_networks = {
        parse_allowlist_network(network) for network in internal_defaults
    }
    local_defaults = [
        network
        for network in safe_defaults
        if parse_allowlist_network(network) not in internal_networks
    ]
    if not any(
        any(
            _network_is_covered(parse_allowlist_network(network), allowed)
            for allowed in current_networks
        )
        for network in local_defaults
    ):
        return

    updated = [
        *current,
        *(
            network
            for network in internal_defaults
            if parse_allowlist_network(network) not in current_networks
        ),
    ]
    migrate_ipv6 = False
    if not entry.options.get(
        CONF_IPV6_LOCAL_DEFAULTS_MIGRATED,
        entry.data.get(CONF_IPV6_LOCAL_DEFAULTS_MIGRATED, False),
    ):
        meta = entry_allowlist_meta(entry)
        uses_detected_local = not meta or any(
            network in current
            and meta.get(network, {}).get(ATTR_SOURCE) == SOURCE_DETECTED
            for network in local_defaults
        )
        link_local = [
            network
            for network in map(parse_allowlist_network, local_defaults)
            if isinstance(network, IPv6Network) and network.is_link_local
        ]
        if uses_detected_local and link_local:
            migrate_ipv6 = True
            blocked = parse_blocked_networks(entry_blocked_networks(entry))
            for network in link_local:
                covered = any(
                    _network_is_covered(network, allowed)
                    for allowed in current_networks
                )
                explicitly_blocked = any(
                    denied.version == 6 and network.overlaps(denied)
                    for denied in blocked
                )
                if not covered and not explicitly_blocked:
                    updated.append(str(network))
    if updated != current or migrate_ipv6:
        update_allowlist_entry(
            hass,
            updated,
            meta_source=SOURCE_DETECTED,
            mark_ipv6_defaults_migrated=migrate_ipv6,
        )


def migrate_ipv6_loopback_default(hass: HomeAssistant) -> None:
    """Pair the legacy IPv4 localhost default with IPv6 once."""
    entry = _config_entry(hass)
    if entry.options.get("ipv6_loopback_default_migrated"):
        return
    current = entry_ip_addresses(entry)
    networks = parse_allowlist(current)
    ipv4 = parse_allowlist_network("127.0.0.1")
    ipv6 = parse_allowlist_network("::1")
    if ipv4 not in networks:
        return
    if not any(_network_is_covered(ipv6, allowed) for allowed in networks) and not any(
        _network_is_covered(ipv6, blocked)
        for blocked in parse_blocked_networks(entry_blocked_networks(entry))
    ):
        update_allowlist_entry(
            hass,
            [*current, "::1"],
            meta_source=SOURCE_DETECTED,
            mark_ipv6_loopback_migrated=True,
        )
    else:
        update_entry_options(hass, ipv6_loopback_default_migrated=True)


def dismiss_http_notifications(hass: HomeAssistant) -> None:
    """Dismiss Home Assistant HTTP ban/login notifications."""
    from homeassistant.components import persistent_notification

    persistent_notification.async_dismiss(hass, NOTIFICATION_ID_LOGIN)
    persistent_notification.async_dismiss(hass, NOTIFICATION_ID_BAN)


def apply_ban_settings(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Apply integration-owned ban settings to Home Assistant's live app."""
    if native_ip_banning_enabled(hass):
        hass.http.app.setdefault(
            KEY_ORIGINAL_LOGIN_THRESHOLD, hass.http.app[KEY_LOGIN_THRESHOLD]
        )
        hass.http.app[KEY_LOGIN_THRESHOLD] = effective_login_threshold(entry, hass)
    if not entry_ban_notifications_enabled(entry):
        dismiss_http_notifications(hass)


def apply_blocked_networks(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Apply blocked network settings to Home Assistant's live ban lookup."""
    blocked_networks = parse_blocked_networks(entry_blocked_networks(entry))
    default_deny_enabled = entry_default_deny_enabled(entry)
    allowed_region_mode = entry_allowed_region_mode(entry)
    allowed_region_country = entry_allowed_region_country(entry)
    allowed_region_subdivision = entry_allowed_region_subdivision(entry)
    geoip_access_allowed = (
        None
        if allowed_region_mode == ALLOWED_REGION_ANYWHERE
        else lambda remote_addr: geoip_region_allows_ip(
            hass,
            remote_addr,
            allowed_region_mode,
            allowed_region_country,
            allowed_region_subdivision,
        )
    )
    if has_public_region_settings(entry):
        region_settings = entry_public_region_settings(hass, entry)
        regions = frozenset(region_settings["public_region_rules"])
        geoip_access_allowed = (
            (lambda remote_addr: geoip_regions_allow_ip(hass, remote_addr, regions))
            if region_settings["public_region_enabled"]
            else None
        )
    allowlist = hass.http.app.get(KEY_ALLOWLIST, ())
    logging_enabled = entry_blocked_request_logging_enabled(entry)

    blocked_request_observer: BlockedRequestObserver | None = None
    if logging_enabled:

        def observe_blocked_request(remote_addr: IPAddress, reason: str) -> None:
            request = current_request.get()
            if request is not None:
                record_activity(
                    hass,
                    source="home_assistant",
                    ip=str(remote_addr),
                    method=str(getattr(request, "method", "") or ""),
                    path=str(getattr(request, "path", "") or ""),
                    status=403,
                    detail=reason,
                )
                log_blocked_request(hass, remote_addr, reason)

        blocked_request_observer = observe_blocked_request
    if not logging_enabled:
        clear_blocked_request_log_state(hass)

    def callback_path_is_protected(path: str) -> bool:
        return protected_callback_path(path, frozenset(hass.config.components))

    hass.http.app[KEY_BLOCKED_NETWORKS] = blocked_networks
    hass.http.app[KEY_DEFAULT_DENY] = default_deny_enabled

    if not native_ip_banning_enabled(hass):
        return

    ban_manager_ = hass.http.app[KEY_BAN_MANAGER]
    lookup = ban_manager_.ip_bans_lookup
    if isinstance(lookup, NetworkAwareBanLookup):
        lookup.blocked_networks = blocked_networks
        lookup.allowlist = allowlist
        lookup.default_deny_enabled = default_deny_enabled
        lookup.nabu_casa_default_deny_exception = (
            entry.options.get(CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION) is True
        )
        lookup.internal_bypass_networks = hass.http.app.get(
            KEY_INTERNAL_BYPASS_NETWORKS, _supervisor_internal_networks()
        )
        lookup.geoip_access_allowed = geoip_access_allowed
        lookup.callback_route_protection_enabled = (
            entry_callback_route_protection_enabled(entry)
        )
        lookup.callback_path_is_protected = callback_path_is_protected
        lookup.blocked_request_observer = blocked_request_observer
        lookup.companion_observer = companion_name_observer(hass, entry)
        return

    ban_manager_.ip_bans_lookup = NetworkAwareBanLookup(
        dict(lookup),
        blocked_networks,
        allowlist,
        default_deny_enabled,
        hass.http.app.get(
            KEY_INTERNAL_BYPASS_NETWORKS, _supervisor_internal_networks()
        ),
        geoip_access_allowed,
        entry_callback_route_protection_enabled(entry),
        callback_path_is_protected,
        blocked_request_observer,
        nabu_casa_default_deny_exception=(
            entry.options.get(CONF_NABU_CASA_DEFAULT_DENY_EXCEPTION) is True
        ),
    )
    ban_manager_.ip_bans_lookup.companion_observer = companion_name_observer(
        hass, entry
    )


def update_allowlist_entry(
    hass: HomeAssistant,
    ip_addresses: list[str],
    *,
    meta_source: str | None = None,
    mark_ipv6_defaults_migrated: bool = False,
    mark_ipv6_loopback_migrated: bool = False,
) -> None:
    """Persist and apply the current allowlist without a Home Assistant restart."""
    entry = _config_entry(hass)
    allowlist_meta = entry_allowlist_meta(entry)
    if meta_source is None:
        allowlist_meta = {
            network: allowlist_meta[network]
            for network in ip_addresses
            if network in allowlist_meta
        }
    else:
        allowlist_meta = sync_network_list_meta(
            allowlist_meta, ip_addresses, source=meta_source
        )
    updates: dict[str, object] = {
        CONF_IP_ADDRESSES: ip_addresses,
        CONF_ALLOWLIST_ENTRY_META: allowlist_meta,
    }
    if mark_ipv6_defaults_migrated:
        updates[CONF_IPV6_LOCAL_DEFAULTS_MIGRATED] = True
    if mark_ipv6_loopback_migrated:
        updates["ipv6_loopback_default_migrated"] = True
    update_entry_options(hass, **updates)
    hass.http.app[KEY_ALLOWLIST] = parse_allowlist(ip_addresses)
    apply_blocked_networks(hass, _config_entry(hass))


def update_blocked_networks_entry(
    hass: HomeAssistant,
    networks: list[str],
    *,
    meta_source: str | None = None,
) -> None:
    """Persist and apply blocked networks without a Home Assistant restart."""
    entry = _config_entry(hass)
    blocked_meta = entry_blocked_network_meta(entry)
    if meta_source is None:
        blocked_meta = {
            network: blocked_meta[network]
            for network in networks
            if network in blocked_meta
        }
    else:
        blocked_meta = sync_network_list_meta(
            blocked_meta, networks, source=meta_source
        )
    update_entry_options(
        hass,
        **{
            CONF_BLOCKED_NETWORKS: networks,
            CONF_BLOCKED_NETWORK_ENTRY_META: blocked_meta,
        },
    )
    apply_blocked_networks(hass, _config_entry(hass))


def current_allowlist_strings(hass: HomeAssistant) -> list[str]:
    """Return the persisted allowlist strings."""
    return entry_ip_addresses(_config_entry(hass))


def current_blocked_network_strings(hass: HomeAssistant) -> list[str]:
    """Return the persisted blocked network strings."""
    return entry_blocked_networks(_config_entry(hass))


async def async_validate_panel_network_safety(
    hass: HomeAssistant,
    allowlist: list[str],
    blocked_networks: list[str],
    default_deny_enabled: bool,
) -> None:
    """Validate panel network edits against detected local access paths."""
    await async_update_internal_bypass_networks(hass)

    from .config_flow import (
        UnprotectedLocalBlockError,
        _async_detect_home_assistant_subnets,
        _validate_local_block_safety,
    )

    try:
        _validate_local_block_safety(
            allowlist,
            blocked_networks,
            await _async_detect_home_assistant_subnets(hass),
            default_deny_enabled,
        )
    except UnprotectedLocalBlockError as err:
        raise HomeAssistantError(str(err)) from err


async def async_add_allowlist_network(
    hass: HomeAssistant, network_value: str, source: str = SOURCE_SERVICE
) -> None:
    """Add an allowlist network immediately."""
    try:
        normalized_entry = normalize_allowlist_entry(network_value)
        network = (
            None
            if is_allowlist_hostname(normalized_entry)
            else parse_allowlist_network(normalized_entry)
        )
    except ValueError as err:
        if source == SOURCE_PANEL:
            raise HomeAssistantError("Invalid IP address or network.") from err
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="invalid_network",
            translation_placeholders={ATTR_NETWORK: network_value},
        ) from err

    if network is not None and network.prefixlen == 0:
        if source == SOURCE_PANEL:
            raise HomeAssistantError(
                "Allowing every address belongs outside the allowlist."
            )
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="unsafe_allowlist_network",
            translation_placeholders={ATTR_NETWORK: str(network)},
        )

    async with configuration_transaction(hass):
        banned_ips = ban_manager(hass).ip_bans_lookup
        if network is not None and any(
            banned_ip in network for banned_ip in banned_ips
        ):
            message = (
                "An allowlist network cannot include an exact banned IP. "
                "Remove the ban first and try again."
            )
            if source == SOURCE_PANEL:
                raise HomeAssistantError(message)
            raise ServiceValidationError(
                translation_domain=DOMAIN,
                translation_key="network_contains_banned_ip",
                translation_placeholders={ATTR_NETWORK: str(network)},
            )

        current = current_allowlist_strings(hass)
        normalized_network = normalized_entry if network is None else str(network)
        if network is None:
            already_present = any(
                is_allowlist_hostname(current_network)
                and normalize_allowlist_entry(current_network) == normalized_network
                for current_network in current
            )
        else:
            already_present = any(
                not is_allowlist_hostname(current_network)
                and parse_allowlist_network(current_network) == network
                for current_network in current
            )
        if already_present:
            return

        updated = [*current, normalized_network]
        try:
            await async_validate_panel_network_safety(
                hass,
                updated,
                current_blocked_network_strings(hass),
                bool(hass.http.app.get(KEY_DEFAULT_DENY, False)),
            )
        except HomeAssistantError as err:
            if source == SOURCE_PANEL:
                raise
            raise ServiceValidationError(str(err)) from err
        update_allowlist_entry(hass, updated, meta_source=source)
        await async_refresh_dns_allowlist(hass)
    record_allowlist_network_added(hass, normalized_network, source)


async def async_remove_allowlist_network(
    hass: HomeAssistant, network_value: str, source: str = SOURCE_SERVICE
) -> None:
    """Remove an allowlist network immediately."""
    try:
        normalized_entry = normalize_allowlist_entry(network_value)
        if not is_allowlist_hostname(normalized_entry):
            parse_allowlist_network(normalized_entry)
    except ValueError as err:
        if source == SOURCE_PANEL:
            raise HomeAssistantError("Invalid IP address or network.") from err
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="invalid_network",
            translation_placeholders={ATTR_NETWORK: network_value},
        ) from err

    async with configuration_transaction(hass):
        current = current_allowlist_strings(hass)
        if is_allowlist_hostname(normalized_entry):
            remaining_networks = [
                current_network
                for current_network in current
                if normalize_allowlist_entry(current_network) != normalized_entry
            ]
        else:
            network = parse_allowlist_network(normalized_entry)
            remaining_networks = [
                current_network
                for current_network in current
                if is_allowlist_hostname(current_network)
                or parse_allowlist_network(current_network) != network
            ]
        if len(remaining_networks) == len(current):
            return

        try:
            await async_validate_panel_network_safety(
                hass,
                remaining_networks,
                current_blocked_network_strings(hass),
                bool(hass.http.app.get(KEY_DEFAULT_DENY, False)),
            )
        except HomeAssistantError as err:
            if source == SOURCE_PANEL:
                raise
            raise ServiceValidationError(str(err)) from err
        update_allowlist_entry(hass, remaining_networks)
        await async_refresh_dns_allowlist(hass)
    record_allowlist_network_removed(hass, normalized_entry, source)


async def async_add_blocked_network(
    hass: HomeAssistant, network_value: str, source: str = SOURCE_SERVICE
) -> None:
    """Add a managed blocked network immediately."""
    try:
        network = parse_allowlist_network(network_value)
    except ValueError as err:
        if source == SOURCE_PANEL:
            raise HomeAssistantError("Invalid IP address or network.") from err
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="invalid_network",
            translation_placeholders={ATTR_NETWORK: network_value},
        ) from err

    if network.prefixlen == 0:
        message = "Blocking every address belongs in default-deny mode."
        if source == SOURCE_PANEL:
            raise HomeAssistantError(message)
        raise ServiceValidationError(message)

    async with configuration_transaction(hass):
        current = current_blocked_network_strings(hass)
        normalized_network = str(network)
        current_networks = {
            parse_allowlist_network(current_network) for current_network in current
        }
        if network in current_networks:
            return

        updated = [*current, normalized_network]
        try:
            await async_validate_panel_network_safety(
                hass,
                current_allowlist_strings(hass),
                updated,
                bool(hass.http.app.get(KEY_DEFAULT_DENY, False)),
            )
        except HomeAssistantError as err:
            if source == SOURCE_PANEL:
                raise
            raise ServiceValidationError(str(err)) from err
        update_blocked_networks_entry(hass, updated, meta_source=source)
    record_blocked_network_added(hass, normalized_network, source)


async def async_remove_blocked_network(
    hass: HomeAssistant, network_value: str, source: str = SOURCE_SERVICE
) -> None:
    """Remove a managed blocked network immediately."""
    try:
        network = parse_allowlist_network(network_value)
    except ValueError as err:
        if source == SOURCE_PANEL:
            raise HomeAssistantError("Invalid IP address or network.") from err
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="invalid_network",
            translation_placeholders={ATTR_NETWORK: network_value},
        ) from err

    async with configuration_transaction(hass):
        current = current_blocked_network_strings(hass)
        remaining_networks = [
            current_network
            for current_network in current
            if parse_allowlist_network(current_network) != network
        ]
        if len(remaining_networks) == len(current):
            return

        update_blocked_networks_entry(hass, remaining_networks)
    record_blocked_network_removed(hass, str(network), source)
