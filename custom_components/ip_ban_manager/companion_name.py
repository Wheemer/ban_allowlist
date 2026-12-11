"""Identify certificate enrollments from normal Companion app traffic."""

from collections.abc import Callable

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.http import current_request

from .const import CONF_NPM
from .npm_device_registry import NPM_DEVICE_SERIAL, rename_npm_device
from .npm_mtls import KEY_NPM_MTLS, npm_request_has_verified_client


def companion_name_observer(
    hass: HomeAssistant, entry: ConfigEntry
) -> Callable[[], None]:
    """Observe verified Companion requests without changing their outcome."""
    seen: dict[tuple[str, str], str] = {}

    async def save(serial: str, setup_id: str, name: str, key: tuple[str, str]) -> None:
        try:
            if not await hass.async_add_executor_job(
                rename_npm_device, hass.config.config_dir, setup_id, serial, name
            ):
                seen.pop(key, None)
        except OSError:
            seen.pop(key, None)

    def observe() -> None:
        request = current_request.get()
        if request is None or request.method != "POST":
            return
        prefix = "/api/webhook/"
        if not request.path.startswith(prefix) or not npm_request_has_verified_client(
            request
        ):
            return
        config = entry.options.get(CONF_NPM, entry.data.get(CONF_NPM, {}))
        setup_id = config.get(KEY_NPM_MTLS, {}).get("listener_probe")
        serial = request.headers.get(NPM_DEVICE_SERIAL, "").lower().lstrip("0")
        if not isinstance(setup_id, str) or not serial:
            return
        webhook = request.path.removeprefix(prefix)
        for registration in hass.config_entries.async_entries("mobile_app"):
            if registration.data.get("webhook_id") == webhook:
                name = registration.data.get("device_name")
                if isinstance(name, str) and name.strip():
                    key = (setup_id, serial)
                    if seen.get(key) != name:
                        if len(seen) >= 256:
                            seen.clear()
                        seen[key] = name
                        hass.async_create_task(save(serial, setup_id, name[:64], key))
                return

    return observe
