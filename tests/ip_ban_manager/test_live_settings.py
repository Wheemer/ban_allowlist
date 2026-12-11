"""Exercise settings recovery through a real config-entry removal and reinstall."""

import json
import stat

import pytest
from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError

from custom_components.ip_ban_manager.const import (
    ATTR_BANNED_IPS,
    CONF_BLOCKED_NETWORKS,
    CONF_IP_ADDRESSES,
    DOMAIN,
)
from custom_components.ip_ban_manager.entry_helpers import entry_blocked_networks
from custom_components.ip_ban_manager.file_store import config_export_path
from custom_components.ip_ban_manager.live_settings import settings_path

from .test_setup import setup_ip_ban_manager


@pytest.mark.asyncio
async def test_panel_save_failure_keeps_previous_settings(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unwritable live file must not acknowledge or retain a failed save."""
    from custom_components.ip_ban_manager import live_settings, panel

    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    before = dict(entry.options)
    path = settings_path(hass)
    old_file = path.read_bytes()

    def fail_write(*_args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(live_settings, "atomic_write_text", fail_write)
    with pytest.raises(HomeAssistantError, match="Could not save"):
        await panel.async_panel_set_options(hass, {"login_attempts_threshold": 23})
    assert entry.options == before
    assert path.read_bytes() == old_file


@pytest.mark.asyncio
async def test_reinstall_restores_last_settings_and_warns(hass: HomeAssistant) -> None:
    """Restore restrictions automatically without overwriting either backup or bans."""
    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    manual = config_export_path(hass)
    manual.parent.mkdir(parents=True, exist_ok=True)
    manual.write_text("manual backup", encoding="utf-8")
    hass.config_entries.async_update_entry(
        entry,
        options={
            **entry.options,
            CONF_IP_ADDRESSES: ["192.168.1.0/24"],
            CONF_BLOCKED_NETWORKS: ["203.0.113.0/24"],
        },
    )
    await hass.async_block_till_done()
    recovery = settings_path(hass)
    assert stat.S_IMODE(recovery.stat().st_mode) == 0o600
    assert ATTR_BANNED_IPS not in json.loads(recovery.read_text(encoding="utf-8"))
    await hass.config_entries.async_remove(entry.entry_id)
    assert recovery.is_file()

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "user"}
    )
    assert result["type"] == "create_entry"
    await hass.async_block_till_done()
    restored = hass.config_entries.async_entries(DOMAIN)[0]
    assert restored.state.value == "loaded"
    assert entry_blocked_networks(restored) == ["203.0.113.0/24"]
    assert manual.read_text(encoding="utf-8") == "manual backup"
    notices = persistent_notification._async_get_or_create_notifications(hass)
    assert "ip_ban_manager_recovery" in notices


@pytest.mark.asyncio
async def test_invalid_recovery_is_not_overwritten(hass: HomeAssistant) -> None:
    """Leave a malformed recovery file intact and report setup failure."""
    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    await hass.config_entries.async_remove(entry.entry_id)
    recovery = settings_path(hass)
    recovery.write_text("{broken", encoding="utf-8")
    await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    await hass.async_block_till_done()
    assert hass.config_entries.async_entries(DOMAIN)[0].state.value == "setup_error"
    assert recovery.read_text(encoding="utf-8") == "{broken"


@pytest.mark.asyncio
async def test_existing_entry_migrates_and_subsequent_load_uses_disk(
    hass: HomeAssistant,
) -> None:
    """Create the live file on upgrade and use it instead of stale entry options."""
    path = settings_path(hass)
    assert not path.exists()
    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["data"][CONF_IP_ADDRESSES] == list(entry.data[CONF_IP_ADDRESSES])
    saved["options"][CONF_BLOCKED_NETWORKS] = ["203.0.113.0/24"]
    path.write_text(json.dumps(saved), encoding="utf-8")
    assert not entry_blocked_networks(entry)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry_blocked_networks(entry) == ["203.0.113.0/24"]
    notices = persistent_notification._async_get_or_create_notifications(hass)
    assert "ip_ban_manager_recovery" not in notices


@pytest.mark.asyncio
@pytest.mark.parametrize("reinstall", [False, True])
async def test_legacy_settings_move_preserves_restrictions(
    hass: HomeAssistant, reinstall: bool
) -> None:
    """Move the old live file on reload or reinstall without resetting policy."""
    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    hass.config_entries.async_update_entry(
        entry,
        options={
            **entry.options,
            CONF_BLOCKED_NETWORKS: ["203.0.113.0/24"],
            "public_region_enabled": True,
            "public_region_rules": {"CA-NL": 5, "CA-ON": 5},
        },
    )
    await hass.async_block_till_done()
    path = settings_path(hass)
    legacy = config_export_path(hass).with_name("settings.json")
    legacy.parent.mkdir(parents=True, exist_ok=True)
    path.replace(legacy)
    manual = config_export_path(hass)
    manual.write_text("manual backup", encoding="utf-8")
    if reinstall:
        await hass.config_entries.async_remove(entry.entry_id)
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
        assert result["type"] == "create_entry"
        await hass.async_block_till_done()
        entry = hass.config_entries.async_entries(DOMAIN)[0]
    else:
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
    assert entry.state.value == "loaded"
    assert entry_blocked_networks(entry) == ["203.0.113.0/24"]
    assert entry.options["public_region_enabled"] is True
    assert entry.options["public_region_rules"] == {"CA-NL": 5, "CA-ON": 5}
    assert path.is_file()
    assert not legacy.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert manual.read_text(encoding="utf-8") == "manual backup"


@pytest.mark.asyncio
@pytest.mark.parametrize("list_type", ["allowlist", "blocked"])
@pytest.mark.parametrize("operation", ["add", "remove"])
async def test_failed_network_write_rolls_back_live_policy(
    hass, monkeypatch, list_type, operation
):
    """Keep options, disk, and enforcement unchanged after a write failure."""
    from ipaddress import ip_address

    from homeassistant.components.http.ban import KEY_BAN_MANAGER

    from custom_components.ip_ban_manager import live_settings, network_policy

    await setup_ip_ban_manager(hass)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    value = "8.8.4.4"
    add = getattr(network_policy, f"async_add_{list_type}_network")
    remove = getattr(network_policy, f"async_remove_{list_type}_network")
    if operation == "remove":
        await add(hass, value)
    before = dict(entry.options)
    before_file = settings_path(hass).read_bytes()
    lookup = hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    before_policy = (lookup.allowlist, lookup.blocked_networks)
    before_blocked = ip_address(value) in lookup

    def fail_write(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(live_settings, "atomic_write_text", fail_write)
    with pytest.raises(HomeAssistantError, match="Could not save"):
        await (add if operation == "add" else remove)(hass, value)

    assert entry.options == before
    assert settings_path(hass).read_bytes() == before_file
    assert (lookup.allowlist, lookup.blocked_networks) == before_policy
    assert (ip_address(value) in lookup) == before_blocked


@pytest.mark.asyncio
async def test_concurrent_allowlist_edits_preserve_both_updates(hass, monkeypatch):
    """Do not let the second edit read a stale copy while the first validates."""
    import asyncio

    from custom_components.ip_ban_manager import network_policy

    await setup_ip_ban_manager(hass)
    entered, release = asyncio.Event(), asyncio.Event()
    calls = 0

    async def validate(*_args):
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            await release.wait()

    monkeypatch.setattr(network_policy, "async_validate_panel_network_safety", validate)
    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        tasks.create_task(network_policy.async_add_allowlist_network(hass, "8.8.4.4"))
        await entered.wait()
        tasks.create_task(network_policy.async_add_allowlist_network(hass, "1.1.1.1"))
        await asyncio.sleep(0)
        assert calls == 1
        release.set()

    expected = {"8.8.4.4/32", "1.1.1.1/32"}
    assert expected <= set(network_policy.current_allowlist_strings(hass))
    persisted = json.loads(settings_path(hass).read_text())
    assert expected <= set(persisted["options"][CONF_IP_ADDRESSES])
