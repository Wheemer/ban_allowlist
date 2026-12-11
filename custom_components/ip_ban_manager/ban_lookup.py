"""Network-aware ban lookup helpers used by IP Ban Manager."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from ssl import CERT_REQUIRED, SSLError, SSLObject, SSLSocket
from urllib.parse import urlsplit

from hass_nabucasa.remote import is_cloud_request
from homeassistant.components.http.ban import IpBan
from homeassistant.helpers.http import current_request

from .blocked_request_log import (
    BLOCK_REASON_DEFAULT_DENY,
    BLOCK_REASON_EXACT_BAN,
    BLOCK_REASON_NETWORK,
    BLOCK_REASON_REGION,
)
from .npm_mtls import npm_request_has_verified_client

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network
BlockedRequestObserver = Callable[[IPAddress, str], None]

_EXACT_BAN_MEMBERSHIP: ContextVar[bool] = globals().get(
    "_EXACT_BAN_MEMBERSHIP",
    ContextVar("ip_ban_manager_exact_membership", default=False),
)


@contextmanager
def exact_ban_membership() -> Iterator[None]:
    """Limit HA's add-ban deduplication to stored bans in this task."""
    token = _EXACT_BAN_MEMBERSHIP.set(True)
    try:
        yield
    finally:
        _EXACT_BAN_MEMBERSHIP.reset(token)


SUPERVISOR_DOCKER_PARENT_NETWORK = IPv4Network("172.30.0.0/16")
SUPERVISOR_INTERNAL_NETWORKS: tuple[IPNetwork, ...] = (
    SUPERVISOR_DOCKER_PARENT_NETWORK,
)
CALLBACK_ROUTE_EXACT_PATHS = frozenset({"/auth/token"})
CALLBACK_ROUTE_PREFIXES = ("/api/webhook/",)
INTEGRATION_CALLBACK_EXACT_PATHS = {
    "alexa": frozenset({"/api/alexa"}),
    "fitbit": frozenset({"/api/fitbit/callback"}),
    "google_assistant": frozenset({"/api/google_assistant"}),
    "html5": frozenset({"/api/notify.html5/callback"}),
    "loqed": frozenset({"/api/loqed/webhook"}),
    "telegram_bot": frozenset({"/api/telegram_webhooks"}),
}
INTEGRATION_CALLBACK_PREFIXES = {"alexa": ("/api/alexa/",)}


class NetworkAwareBanLookup(dict[IPAddress, IpBan]):
    """IP ban lookup that also blocks configured networks."""

    def __init__(
        self,
        values: dict[IPAddress, IpBan],
        blocked_networks: tuple[IPNetwork, ...],
        allowlist: tuple[IPNetwork, ...],
        default_deny_enabled: bool,
        internal_bypass_networks: tuple[IPNetwork, ...] | None = None,
        geoip_access_allowed: Callable[[IPAddress], bool] | None = None,
        callback_route_protection_enabled: bool = True,
        callback_path_is_protected: Callable[[str], bool] | None = None,
        blocked_request_observer: BlockedRequestObserver | None = None,
        *,
        nabu_casa_default_deny_exception: bool = False,
    ) -> None:
        """Initialize the lookup from Home Assistant's exact IP bans."""
        super().__init__(
            (
                _normalize_remote_addr(address),
                (
                    ban
                    if _normalize_remote_addr(address) == address
                    else IpBan(_normalize_remote_addr(address), banned_at=ban.banned_at)
                ),
            )
            for address, ban in values.items()
        )
        self.blocked_networks = blocked_networks
        self.allowlist = allowlist
        self.default_deny_enabled = default_deny_enabled
        self.nabu_casa_default_deny_exception = nabu_casa_default_deny_exception
        self.internal_bypass_networks = (
            internal_bypass_networks or _supervisor_internal_networks()
        )
        self.geoip_access_allowed = geoip_access_allowed
        self.callback_route_protection_enabled = callback_route_protection_enabled
        self.callback_path_is_protected = callback_path_is_protected
        self.blocked_request_observer = blocked_request_observer
        self.companion_observer: Callable[[], None] | None = None

    def _blocked(self, remote_addr: IPAddress, reason: str) -> bool:
        """Report a managed rejection and return the lookup result."""
        request = current_request.get()
        if (
            self.blocked_request_observer is not None
            and request is not None
            and request.path
            not in {
                "/api/ip_ban_manager/manage",
                "/api/ip_ban_manager/npm-region-auth",
            }
        ):
            self.blocked_request_observer(remote_addr, reason)
        return True

    def __contains__(self, key: object) -> bool:
        """Apply the policy for the current Home Assistant request."""
        blocked = self.is_blocked(key)
        if not blocked and not _EXACT_BAN_MEMBERSHIP.get() and self.companion_observer:
            self.companion_observer()
        return blocked

    def is_blocked(
        self, key: object, *, allow_nabu_casa_exception: bool = True
    ) -> bool:
        """Evaluate an IP independently of tunnel provenance when requested."""
        if not isinstance(key, (IPv4Address, IPv6Address)):
            return False

        remote_addr = _normalize_remote_addr(key)
        if _EXACT_BAN_MEMBERSHIP.get():
            return dict.__contains__(self, key) or dict.__contains__(self, remote_addr)
        if _is_allowed(remote_addr, self.internal_bypass_networks):
            return False

        if dict.__contains__(self, key):
            return self._blocked(remote_addr, BLOCK_REASON_EXACT_BAN)

        if remote_addr != key and dict.__contains__(self, remote_addr):
            return self._blocked(remote_addr, BLOCK_REASON_EXACT_BAN)

        if self.callback_route_protection_enabled and _current_request_is_callback(
            self.callback_path_is_protected
        ):
            return False

        if _is_allowed(remote_addr, self.allowlist):
            return False

        if self.geoip_access_allowed is not None and not self.geoip_access_allowed(
            remote_addr
        ):
            return self._blocked(remote_addr, BLOCK_REASON_REGION)

        if _is_blocked(remote_addr, self.blocked_networks):
            return self._blocked(remote_addr, BLOCK_REASON_NETWORK)

        if (
            allow_nabu_casa_exception
            and self.nabu_casa_default_deny_exception
            and self.default_deny_enabled
            and _current_request_has_verified_link_certificate()
        ):
            return False

        if self.default_deny_enabled and npm_request_has_verified_client(
            current_request.get()
        ):
            return False
        return (
            self._blocked(remote_addr, BLOCK_REASON_DEFAULT_DENY)
            if self.default_deny_enabled
            else False
        )

    def __bool__(self) -> bool:
        """Keep Home Assistant's ban middleware active for network-only blocks."""
        return bool(
            dict.__len__(self)
            or self.blocked_networks
            or self.default_deny_enabled
            or self.geoip_access_allowed is not None
        )


def _supervisor_host_from_env() -> str | None:
    """Return the Supervisor host from Home Assistant's Supervisor environment."""
    supervisor = os.environ.get("SUPERVISOR")
    if not supervisor:
        return None
    if "://" in supervisor:
        return urlsplit(supervisor).hostname
    if supervisor.count(":") == 1 and "." in supervisor:
        return supervisor.split(":", 1)[0]
    return supervisor


def _supervisor_internal_networks() -> tuple[IPNetwork, ...]:
    """Return narrow internal networks that should not be blocked by managed rules."""
    networks: list[IPNetwork] = []
    supervisor_host = _supervisor_host_from_env()
    if supervisor_host is None:
        return tuple(networks)

    with suppress(ValueError):
        supervisor_addr = ip_address(supervisor_host)
        if isinstance(supervisor_addr, IPv4Address):
            networks.insert(0, IPv4Network(f"{supervisor_addr}/32"))
        else:
            networks.insert(0, IPv6Network(f"{supervisor_addr}/128"))

    return tuple(dict.fromkeys(networks))


def _normalize_remote_addr(remote_addr: IPAddress) -> IPAddress:
    """Normalize runtime addresses into the family users configured."""
    if isinstance(remote_addr, IPv6Address) and remote_addr.scope_id is not None:
        remote_addr = IPv6Address(remote_addr.packed)
    if isinstance(remote_addr, IPv6Address) and remote_addr.ipv4_mapped is not None:
        return remote_addr.ipv4_mapped

    return remote_addr


def _current_request_has_verified_link_certificate() -> bool:
    """Trust only certificates verified by the Link connection's TLS stack."""
    if not is_cloud_request.get():
        return False
    request = current_request.get()
    if request is None or request.transport is None:
        return False
    tls = request.transport.get_extra_info("ssl_object")
    if not isinstance(tls, (SSLObject, SSLSocket)):
        return False
    if tls.context.verify_mode != CERT_REQUIRED:
        return False
    try:
        return bool(tls.getpeercert(binary_form=True))
    except (SSLError, ValueError):
        return False


def _current_request_is_callback(
    callback_path_is_protected: Callable[[str], bool] | None = None,
) -> bool:
    """Return whether the active HA request is a known callback route."""
    request = current_request.get()
    if request is None:
        return False

    return (callback_path_is_protected or protected_callback_path)(request.path)


def protected_callback_path(
    path: str, component_domains: frozenset[str] = frozenset()
) -> bool:
    """Return whether a path must remain reachable for integration callbacks."""
    if path in CALLBACK_ROUTE_EXACT_PATHS or any(
        path.startswith(prefix) for prefix in CALLBACK_ROUTE_PREFIXES
    ):
        return True

    return any(
        path in INTEGRATION_CALLBACK_EXACT_PATHS.get(domain, ())
        or any(
            path.startswith(prefix)
            for prefix in INTEGRATION_CALLBACK_PREFIXES.get(domain, ())
        )
        for domain in component_domains
    )


def _is_allowed(remote_addr: IPAddress, allowlist: tuple[IPNetwork, ...]) -> bool:
    """Return whether a remote address is covered by the allowlist."""
    normalized_addr = _normalize_remote_addr(remote_addr)
    return any(normalized_addr in allowed_network for allowed_network in allowlist)


def _is_blocked(
    remote_addr: IPAddress, blocked_networks: tuple[IPNetwork, ...]
) -> bool:
    """Return whether a remote address is covered by blocked networks."""
    normalized_addr = _normalize_remote_addr(remote_addr)
    return any(
        normalized_addr in blocked_network for blocked_network in blocked_networks
    )
