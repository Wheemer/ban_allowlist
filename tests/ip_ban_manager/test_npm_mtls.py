"""Verify certificate provenance and selected-host scoping."""

from hashlib import sha256
from ssl import CERT_NONE, CERT_REQUIRED, SSLObject
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from homeassistant.exceptions import HomeAssistantError
from multidict import CIMultiDict

from custom_components.ip_ban_manager.const import CONF_NPM
from custom_components.ip_ban_manager.nginx_proxy_manager import (
    _npm_advanced_config_is_deny_only,
)
from custom_components.ip_ban_manager.npm_device_registry import (
    npm_device_inventory,
    record_npm_device,
    rename_npm_device,
)
from custom_components.ip_ban_manager.npm_mtls import (
    KEY_NPM_MTLS,
    NPM_MTLS_HEADER,
    normalize_npm_mtls,
    npm_mtls_tls_rules,
    npm_request_has_verified_client,
    selected_npm_mtls,
)
from custom_components.ip_ban_manager.storage_keys import KEY_CONFIG_ENTRY

PROXY_CERT = b"proxy-certificate"


def test_npm_device_metadata_updates_preserve_custom_name(tmp_path):
    """A later verified connection updates the address, not the user's name."""
    (tmp_path / ".storage").mkdir()
    config = str(tmp_path)
    kwargs = {"serial": "00ABCD", "expires": "Dec 11 01:11:43 2027 GMT"}
    record_npm_device(
        config,
        "setup",
        "Android device",
        **kwargs,
        agent="Home Assistant/2026.11.2-25800 (Android 17; Pixel 7)",
        remote="192.0.2.1",
    )
    assert rename_npm_device(config, "setup", "abcd", "My phone")
    record_npm_device(config, "setup", "Client device", **kwargs, remote="2001:db8::1")
    (record,) = npm_device_inventory(config, "setup")
    assert record["display_name"] == "My phone"
    assert record["model"] == "Pixel 7"
    assert record["platform"] == "Android 17"
    assert record["last_ip"] == "2001:db8::1"
    assert not rename_npm_device(config, "different-setup", "abcd", "Wrong phone")


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (
            'if ($realip_remote_addr !~ "^(192[.]168[.]1[.]|127[.]0[.]0[.]1$)") { return 403; }',
            True,
        ),
        ('# LAN only\nif ($remote_addr != "127.0.0.1") {\n  return 403;\n}', True),
        ('if ($remote_addr != "127.0.0.1") { return 302 /other; }', False),
        ('if ($remote_addr != "127.0.0.1") { return 403; } auth_request off;', False),
        ("location / { return 403; }", False),
        ('if ($remote_addr != "127.0.0.1") { satisfy any; return 403; }', False),
    ],
)
def test_advanced_deny_only_rules(config, expected):
    """Accept address guards without allowing a broader authorization override."""
    assert _npm_advanced_config_is_deny_only(config) is expected


SETTINGS = {
    "client_ca": "/data/phone-ca.pem",
    "upstream_ca": "/data/server-ca.pem",
    "proxy_certificate": "/data/npm.pem",
    "proxy_key": "/data/npm-key.pem",
    "proxy_fingerprint": sha256(PROXY_CERT).hexdigest(),
}


def test_rule_scope_and_safe_inputs():
    """Pin the configuration to the selected host and require a verified hop."""
    config = {KEY_NPM_MTLS: normalize_npm_mtls(SETTINGS, 4)}
    assert not selected_npm_mtls(config, 5)
    rules = npm_mtls_tls_rules(selected_npm_mtls(config, 4), "https://ha.local:8123")
    assert "ssl_verify_client optional;" in rules
    assert "proxy_ssl_verify on;" in rules
    assert "proxy_ssl_name ha.local;" in rules
    assert any(
        NPM_MTLS_HEADER in rule and "$ssl_client_verify" in rule for rule in rules
    )
    with pytest.raises(HomeAssistantError, match="requires an HTTPS"):
        npm_mtls_tls_rules(SETTINGS, "http://ha.local:8123")
    with pytest.raises(HomeAssistantError, match="absolute NPM container path"):
        normalize_npm_mtls({**SETTINGS, "proxy_key": "/data/x; deny all;"}, 4)


@pytest.mark.parametrize(
    ("headers", "mode", "cert", "host", "expected"),
    [
        (["SUCCESS"], CERT_REQUIRED, PROXY_CERT, 4, True),
        (["SUCCESS", "SUCCESS"], CERT_REQUIRED, PROXY_CERT, 4, False),
        (["SUCCESS"], CERT_REQUIRED, b"unrelated-cert", 4, False),
        (["SUCCESS"], CERT_REQUIRED, None, 4, False),
        (["SUCCESS"], CERT_NONE, PROXY_CERT, 4, False),
        (["SUCCESS"], CERT_REQUIRED, PROXY_CERT, 5, False),
        (["NONE"], CERT_REQUIRED, PROXY_CERT, 4, False),
    ],
)
def test_proxy_assertion_needs_pinned_mtls(headers, mode, cert, host, expected):
    """An assertion is unusable without the matching authenticated TLS peer."""
    entry = SimpleNamespace(
        data={},
        options={
            CONF_NPM: {
                "enabled": True,
                "proxy_host_id": host,
                KEY_NPM_MTLS: normalize_npm_mtls(SETTINGS, 4),
            }
        },
    )
    tls = Mock(spec=SSLObject)
    tls.context.verify_mode = mode
    tls.getpeercert.return_value = cert
    request = Mock(
        headers=CIMultiDict((NPM_MTLS_HEADER, value) for value in headers),
        app={KEY_CONFIG_ENTRY: entry},
    )
    request.transport.get_extra_info.return_value = tls
    assert npm_request_has_verified_client(request) is expected


@pytest.mark.asyncio
async def test_policy_only_enables_phone_certificates_on_selected_host(monkeypatch):
    """Keep every other managed host on its ordinary regional/IP policy."""
    from unittest.mock import AsyncMock

    from custom_components.ip_ban_manager import nginx_proxy_manager as npm

    selected = npm.NpmProxyHost(
        4,
        ("ha.example",),
        0,
        True,
        "",
        forward_origin="https://ha.local",
        https_only=True,
    )
    other = npm.NpmProxyHost(
        5, ("other.example",), 0, True, "", forward_origin="http://other.local"
    )
    config = {
        "proxy_host_id": 4,
        "region_auth_secret": "test_secret",
        KEY_NPM_MTLS: normalize_npm_mtls(SETTINGS, 4),
    }
    hass = SimpleNamespace(
        config=SimpleNamespace(components=set()), data={}, http=SimpleNamespace(app={})
    )
    entry = SimpleNamespace(options={}, data={})
    monkeypatch.setattr(npm, "entry_default_deny_enabled", lambda _: True)
    monkeypatch.setattr(
        npm, "entry_public_region_settings", lambda *_: {"public_region_enabled": True}
    )
    monkeypatch.setattr(npm, "entry_callback_route_protection_enabled", lambda _: False)
    reconcile = AsyncMock(return_value=[4, 5])
    monkeypatch.setattr(npm, "_reconcile_proxy_policies", reconcile)
    await npm._reconcile_npm_policy(
        hass,
        entry,
        config,
        Mock(),
        [selected, other],
        enabled=True,
        protect_all_domains=True,
    )
    rules = reconcile.await_args.kwargs["desired_rules"]
    assert "ssl_verify_client optional;" in rules[4]
    assert "deny all;" not in rules[4]
    assert "ssl_verify_client optional;" not in rules[5]
    assert "deny all;" in rules[5]
    assert f'    proxy_set_header {NPM_MTLS_HEADER} "";' in rules[5]
    assert "    proxy_ssl_verify on;" in rules[5]

    config[KEY_NPM_MTLS]["exception_enabled"] = False
    await npm._reconcile_npm_policy(
        hass,
        entry,
        config,
        Mock(),
        [selected, other],
        enabled=True,
        protect_all_domains=True,
    )
    off_rules = reconcile.await_args.kwargs["desired_rules"]
    assert "ssl_verify_client optional;" not in off_rules[4]
    assert "proxy_ssl_verify on;" in off_rules[4]
    assert "proxy_ssl_certificate /data/npm.pem;" in off_rules[4]
    assert "deny all;" in off_rules[4]
    assert off_rules[5] == rules[5]


@pytest.mark.asyncio
async def test_turn_off_preserves_upstream_tls_configuration(monkeypatch):
    """Turning off eligibility must not take away the proxy TLS identity."""
    from unittest.mock import AsyncMock

    from custom_components.ip_ban_manager import nginx_proxy_manager as npm

    settings = normalize_npm_mtls(SETTINGS, 4)
    config = {"enabled": True, "proxy_host_id": 4, KEY_NPM_MTLS: settings}
    entry = SimpleNamespace(options={CONF_NPM: config}, data={})
    hass = SimpleNamespace(data={}, http=SimpleNamespace(app={KEY_CONFIG_ENTRY: entry}))
    client = Mock(proxy_hosts=AsyncMock(return_value=[]))
    monkeypatch.setattr(npm, "_config_entry", lambda _: entry)
    monkeypatch.setattr(npm, "NpmClient", lambda *_: client)
    reconcile = AsyncMock(return_value=[4])
    monkeypatch.setattr(npm, "_reconcile_npm_policy", reconcile)
    persist = Mock()
    monkeypatch.setattr(npm, "_persist_npm_config", persist)

    await npm.async_set_npm_mtls(hass, None)

    proposed = reconcile.await_args.args[2][KEY_NPM_MTLS]
    assert proposed == {**settings, "exception_enabled": False}
    assert persist.call_args.args[1][KEY_NPM_MTLS] == proposed
    assert settings["exception_enabled"] is True
