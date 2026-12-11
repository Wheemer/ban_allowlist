# Configuration And Reference

[Back to the README](../README.md) | [Emergency disable](#emergency-disable) | [Release summary](../RELEASES.md)

Detailed setup, behavior, recovery, and automation reference for IP Ban Manager.

## Install

On Home Assistant 2026.11 or later, use [Marketplace](https://www.home-assistant.io/integrations/marketplace/#custom-repositories).

[![Open IP Ban Manager in Home Assistant Marketplace](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=Wheemer&repository=ip-ban-manager&category=integration)

1. Open **Settings > Marketplace** and select **Add from link**.
2. Enter `https://github.com/Wheemer/ip-ban-manager`. Connect GitHub if prompted, then select **Add**.
3. Open **IP Ban Manager** and install it.
4. Restart Home Assistant Core, then add **IP Ban Manager** from **Settings > Devices & services > Add integration**.

On supported Home Assistant versions before 2026.11, open **HACS > Custom repositories**, add the same URL as an **Integration**, then follow steps 3 and 4.

Restart Home Assistant Core after installing or updating. Reloading the integration tears down and restores its hooks, services, and panel API, and reloads its runtime Python modules. A reload does not replace every imported module, so it is not a substitute for the post-update Core restart.

Active integration calls finish before runtime Python is reloaded. Failed reloads
restore the previous module bindings instead of leaving a partially replaced
runtime. Process-lifetime keys and the reload coordinator still require the
post-update Core restart.

## Configure

Normal setup is done from the UI. The integration name is **IP Ban Manager** and service calls use `ip_ban_manager.*`.

Home Assistant's built-in HTTP IP banning must still be enabled.

On Home Assistant `2026.8` and newer, open **Settings > System > Network**, find **HTTP server**, turn on **Enable IP banning**, set **Login attempts before ban** to a positive value, and save. Home Assistant restarts and asks an administrator to confirm the new HTTP settings.

On Home Assistant `2026.7` and older, add this to `configuration.yaml` and restart:

```yaml
http:
  ip_ban_enabled: true
```

The login-attempt threshold is managed by IP Ban Manager after setup. If IP banning is not enabled, IP Ban Manager creates a Home Assistant Repair with a link to Home Assistant's HTTP documentation. It does not edit Home Assistant's HTTP settings or `configuration.yaml` automatically.

IP Ban Manager does not import `ban_allowlist:` YAML automatically. If your old
allowlist is in YAML rather than a config entry, copy the addresses you want to
keep into **Allowed IPs** after setup. See [Migrating From Ban Allowlist](../README.md#migrating-from-ban-allowlist).

## Live Panel

Open **Settings > Devices & services > IP Ban Manager > Configure**. The panel is
administrator-only. **Show in sidebar** adds a menu entry; turning it off does not
remove access through **Configure**.

The panel has five tabs:

- **Activity:** incoming traffic, with Recent and History views.
- **Allowed IPs:** trusted addresses and silenced-login notifications.
- **Blocking:** Blocked IPs, Blocked Networks, and Public Region Lock.
- **Notifications:** ban alerts, allowlisted-login alerts, and activity logging.
- **Settings:** general options, automatic bans, NPM edge protection, GeoIP, and configuration backups.

Switches save immediately. Login attempts and history retention save valid edits
when you leave the field or press Enter, not while typing. Bottom toasts identify
the setting and saved value; failed saves show an error. Risky changes still
require confirmation. Region-rule edits keep their own **Apply** button.

Desktop action buttons use compact icons with hover and keyboard-focus tooltips;
touch devices keep larger buttons with text labels. Tabs remain labeled. Only
Activity spans the full desktop page; other tabs use two columns when space
permits and stack on narrow screens. Incoming activity updates without refreshing
the whole panel. Allowed IPs **Add** stays inactive while its field is empty.

List **Add**, **Block**, and **Remove** actions apply immediately. Panel changes
do not require a Home Assistant restart. Installing or updating the integration
still requires a Core restart.

When upgrading an existing local-safe-default configuration, IP Ban Manager can
add the detected IPv6 link-local subnet to **Allowed IPs** once. This preserves
local hostname access that uses IPv6 instead of IPv4. The entry is visible and
removable; removing it is respected on later reloads. Custom configurations and
explicit overlapping IPv6 network blocks are not overridden. Other IPv6 networks
still require their own allowed entries.

### Incoming activity

**Incoming Activity** groups requests by source IP and updates automatically. **Recent**
covers the last 15 minutes; **History** retains up to 1,000 sanitized events for 24 hours by default,
with up to 200 grouped rows displayed. Allowed IPs are excluded from both views.

Set **History retention (hours)** under **Settings** to choose 1-168 hours.
The 1,000-event limit still applies. Shortening retention deletes older history;
extending it cannot recover expired entries. The retention setting is included in
configuration backups; the activity history itself is not.

Home Assistant alone provides failed-login activity and, when enabled, managed blocked
requests. It is not a complete access log or a list of logged-in sessions. Connecting
NGINX Proxy Manager adds access-log entries from the managed proxy hosts.

By default, requests rejected by the current IP Ban Manager policy are hidden. Turn on
**Show blocked requests** to include them in both tabs and log HA-side denials. This
records the effective client IP, reason, method, and path. Repeated HA log messages for
the same IP and reason are rate-limited. Requests rejected before the integration's
HTTP hook cannot be recorded by that hook.

History omits query strings, headers, cookies, and request bodies. Paths and IP addresses
are still retained locally. NPM HTTP 403 responses are marked as possible policy denials;
the access log does not establish which rule or upstream service produced the response.

Blocked-network rows show when each entry was added and how it was created (panel, service, backup restore, and similar sources). Legacy managed-network rows added before tracking show **Added before tracking**. Exact blocked-IP rows show Home Assistant's native ban time and, when GeoIP labels are enabled, an approximate location. Allowed IP rows show the address only.

### Allowed IPs

Allowed IPs are trusted addresses and networks that should not be blocked. Supported entries:

- IPv4 address: `192.168.1.10`
- IPv6 address: `2001:db8::10`
- CIDR network: `192.168.1.0/24`
- IPv6 CIDR network: `2001:db8::/64`
- IPv4 wildcard network: `192.168.1.*`
- IPv6 wildcard network: `2001:db8:1:2:*` (expands to `/64`; `2001:db8::*` expands to `/32`)
- DNS hostname: `phone.example.org` (forward-resolved to its current IPv4/IPv6 addresses; reverse DNS is not used)

DNS hostnames refresh every minute. If resolution fails, the last successful
addresses remain trusted for at most five minutes, then expire. Restoring a
backup refreshes hostname entries immediately; connected NPM rules follow changes
to their resolved addresses automatically.

Allowed entries override managed blocked networks, default-deny mode, and Public Region
Lock. Exact IP bans take precedence; **Bans inside Allowed IPs** permits automatic bans
of trusted sources. With that option off, setup removes pre-existing bans covered by
explicit IP/network allowlist entries. A DNS hostname match does not remove a
deliberate exact ban; the conflict is reported instead.

The setup and Configure safe-default option can add Home Assistant's detected
local access paths plus relevant internal container/Supervisor addresses. Those
entries are shown in **Allowed IPs** so they are visible, editable, and backed up
with the rest of the integration settings.

When **Block everything outside Allowed IPs** is enabled, **Allow Nabu Casa
remote access (mTLS)** can exempt verified Home Assistant Link connections
from that allowlist requirement. It is off by default and requires Home
Assistant 2026.12 or later with **Require client certificates for remote access**
configured in the HTTP settings. See [Home Assistant's official HTTP setup
instructions](https://www.home-assistant.io/integrations/http/#options-in-the-ui).
Only connections that present a client
certificate verified by the Link TLS server qualify. Home Assistant still
requires authentication, and exact bans, blocked networks, and Public Region
Lock remain in effect. Direct and NGINX Proxy Manager connections are not exempt.
Test your client certificate from outside your network before relying on it.

On supported Home Assistant versions, **Set up Link client certificate** in
**Settings > Advanced** can create a dedicated CA and generate a
password-protected device certificate. Download and import that certificate
on the device. Generate a separate certificate for each device. The wizard
shows the CA path to enter in Home Assistant's HTTP settings; it does not
change those settings or restart Core.

If an SSL peer certificate path is already configured, do not replace it
without planning how existing clients will retain access. Setting a peer CA
can also affect local HTTPS clients. Keep the CA private key and device
downloads private.

### Blocked IPs

Blocked IPs are exact Home Assistant bans. They stay in Home Assistant's native live ban manager and `ip_bans.yaml`.

Existing rows show the IP address and local ban time, plus an approximate location when GeoIP labels and the local database are available. New rows can be entered as just the IP address. When `ip_bans.yaml` is rewritten, the original ban timestamps are preserved and entries stay oldest-first so new bans appear at the bottom, matching Home Assistant's normal file behavior.

### Blocked Networks

Blocked networks are managed by IP Ban Manager. They support IPv4/IPv6 CIDR networks and IPv4/IPv6 wildcard networks. They are enforced behind Home Assistant's normal request path, but they are not written into `ip_bans.yaml` because Home Assistant's native file only supports exact IP bans.

### Safety Checks

IP Ban Manager checks entry formats, conflicting lists, and detected local access paths before applying changes. Individual `/0` allowlist and blocked-network entries are rejected. Clearing multiple exact bans requires confirmation. These checks reduce accidental lockouts but cannot guarantee access through every network or proxy configuration.

Home Assistant's own exact interface addresses, including its IPv6 link-local addresses, are protected internally. Other local clients and detected container/Supervisor networks belong in **Allowed IPs**, where the safe-default option makes those allowances visible and editable.

**Protect integration callbacks** is on by default. It exempts `/auth/token`, `/api/webhook/` routes, and supported integration-specific callback routes from managed network, default-deny, and region restrictions. Integration-specific routes are enabled only when that integration is loaded. Exact IP bans and Home Assistant's own authentication checks still apply.

### NGINX Proxy Manager Edge Protection

IP Ban Manager can optionally enforce its managed rules at NGINX Proxy Manager before unwanted requests reach Home Assistant. Connect with the NPM URL, account email, and password. The password is exchanged for an API token and is not stored by IP Ban Manager.

For regional authorization, NPM calls Home Assistant at the selected proxy host's
forward scheme, host, and port. This is separate from the NPM URL above. If
NPM needs a different Home Assistant destination, send an administrator-authenticated
`POST /api/ip_ban_manager/manage` with
`{"action":"npm_enable","ha_origin":"http://192.168.1.40:8123"}`
(substitute the origin reachable from NPM). The override is saved across syncs;
pass an empty `ha_origin` to return to the proxy host's forward destination.
An unavailable authorization upstream does not bypass regional protection.

Set Home Assistant's external URL before connecting. IP Ban Manager matches its exact hostname against NPM proxy hosts. A single match is selected automatically; otherwise, select the appropriate host in the panel. Enabling edge protection mirrors Allowed IPs, exact bans, blocked networks, and default-deny rules. Public Region Lock uses an authorization subrequest to Home Assistant.

Policy changes synchronize automatically. **Protect all NPM domains** applies the policy to every active Proxy Host found during synchronization; newly added hosts are included on the next sync. Home Assistant callback exceptions remain limited to the selected Home Assistant host.

NPM does not offer conditional proxy-host updates. Avoid editing the same host
in NPM while a policy update is running: an edit made between the integration's
read and write can still race with that update. Rollback checks do not eliminate
this API limitation.

If an NPM token expires, sign in again in the panel using an account with access
to the managed hosts. Removing remote rules requires working NPM credentials;
IP Ban Manager retains the connection details rather than pretending those rules
were removed. Local Home Assistant access does not depend on the NPM connection.

On Home Assistant OS and Supervised installations, the panel detects the Supervisor-managed Nginx Proxy Manager app and pre-fills its local address when available. The NPM email and password are still entered by the user; IP Ban Manager never guesses credentials or reads the NPM database. Container and external-Docker installations continue to use the manual URL field.

Only the clearly marked IP Ban Manager block in each protected host's advanced configuration is changed. Existing NPM settings and unrelated advanced configuration are preserved. Disabling or disconnecting removes our marked blocks from every host IP Ban Manager managed; disconnecting also removes the stored token.

> [!WARNING]
> NPM evaluates edge rules before a request reaches Home Assistant. When **Protect integration callbacks** is enabled, IP Ban Manager mirrors the same protected callback routes to the selected Home Assistant Proxy Host. Exact IP bans still apply to those routes.

#### Client certificates

**NPM client certificates (mTLS)** let clients with a verified device
certificate skip only the default-deny IP allowlist. When **Protect all
domains** is off, the exception applies only to the selected Home Assistant
proxy host. When it is on, the same device certificate works on the protected
HTTPS proxy hosts. Other hosts keep their own HTTPS certificates, upstreams,
and NPM access lists. Home Assistant Link is separate.

Use a Force SSL proxy host without custom locations, custom advanced
configuration, or an NPM access list. Configure trusted proxy forwarding as
usual. The wizard needs a trusted HTTPS connection to NPM's admin API and
certificate-management permissions. Other protected hosts must also use Force
SSL. Disabled proxy hosts are ignored. The wizard preserves simple
address-based advanced rules that only return `403`; other custom rules and
locations must be reviewed before activation. Existing access lists on
secondary hosts must use **Satisfy All**;
a device certificate does not bypass an existing access list.

For initial setup, **Generate device certificate** creates a password-protected download
and stages a separate, mutually authenticated HTTPS listener on Home Assistant
TCP port `18123`. NPM must be able to reach that port on the same address it
already uses for Home Assistant. For bridged containers on separate hosts, this
may require publishing the port. The wizard does not change Home Assistant's
normal HTTP settings, port, or certificate, and does not restart Core.

After importing the first device certificate, use **Verify and enable** from
the selected NPM address. This one-time step tests the private NPM-to-Home
Assistant connection before switching the Home Assistant proxy host. Other hosts use that same listener
for authorization only; their normal upstreams do not change. When
the exception is off, the proxy uses its original upstream; direct access
continues to use the normal Home Assistant port either way. Certificate files
and credentials are not in manual exports. Reopen the panel with the same
browser profile and admin account to recover the existing download and import
password. Once the app connects with the certificate, there is no further
verification or enrollment step for that device.

To add another phone, open **Settings > Nginx Proxy Manager** in the IP Ban
Manager panel on that phone while connected to your home Wi-Fi. Sign in as a
Home Assistant administrator. Select **Set up this device**, download the
certificate, and copy its import password. You do not need remote access to
download the certificate, and you do not need to enable the exception again.

##### Install on your phone

- **Android:** Follow [Home Assistant Companion's TLS client authentication
  instructions](https://companion.home-assistant.io/docs/getting_started/#tls-client-authentication).
  Install the downloaded `.p12` as a **VPN & app user certificate**.
- **iPhone and iPad:** Follow the [Home Assistant community guide for importing
  into the Companion app](https://community.home-assistant.io/t/guide-secure-remote-mtls-and-local-ha-access/1003197).
  Import the `.p12` in the app's **Client Certificate** settings for your
  server. Installing it only as an iOS profile is not enough for the app.

Use the import password shown in IP Ban Manager, then test the Companion app
with Wi-Fi off before relying on remote access.

If Android stays on **Extracting**, retry with the same certificate and its
matching password. Do not set up the phone again just to get another download.
The password and certificate file grant access together; do not share them.

**Enrolled devices** at the bottom of the NPM section distinguishes downloads
from devices that have connected. It shows the model and OS when supplied by
the Companion app and the last verified IP. A matching Companion app
registration can supply the phone's name automatically after it sends a
request with the verified certificate. Turning off a device's exception stops that
certificate from bypassing default deny; it does not change the global policy
or the permissions of other certificates.

## Backup And Restore

The **Backup** section in **Settings** can **Save**, **Restore**, **Download**, and **Upload** a YAML backup.

**Save** / **Restore** use the on-disk file:

```text
/config/ip_ban_manager/ip-ban-manager-backup.yaml
```

**Download** builds the same YAML from the current live settings and saves it through the browser. **Upload** restores from a file you pick on this device.

The backup includes IP Ban Manager settings and a timestamp-preserving copy of Home Assistant's exact IP bans. Invalid backups are rejected before their settings are saved. If applying a validated backup fails, the integration attempts to restore the previous configuration and reports any rollback failure. The GeoIP database and activity history are not included.

Backups also include NGINX Proxy Manager connection settings, the selected proxy host, edge-protection state, and API token. **Treat the backup as a private credential file; do not attach it to public issues.** The account password is not stored or exported. Cached host lists and runtime status are not included.

Restoring the same NPM server and account retains its current token rather than replacing a renewed token with an older backup copy. A new connection uses the backed-up token.

Older backups without NPM settings leave the current NPM connection unchanged. To disable edge protection through a backup, set `settings.nginx_proxy_manager.enabled` to `false` and restore it. Restoring a disabled or different connection first removes our rules from the currently enabled proxy host. If NPM rejects that cleanup, restore stops and reports the error; it does not pretend that remote rules were removed. Restored enabled connections synchronize automatically, including imports through the service. Expired or revoked tokens may require reconnecting through the panel.

## GeoIP Labels

GeoIP labels are optional. Use the GeoIP section's **Download** button to install the free DB-IP City Lite database, then enable location labels. The switch saves immediately; enabling it alone does not download a database. The file is stored at:

```text
/config/ip_ban_manager/geoip/dbip-city-lite.mmdb
```

Remote public-IP locations are looked up locally in the downloaded database. Private and loopback addresses are not geolocated. Location data is approximate and provided by DB-IP.com. The bundled pure-Python MaxMind DB reader avoids installing Python packages inside the Home Assistant container at startup.

After the first download, IP Ban Manager checks for new monthly DB-IP editions
in the background. When one is available, the **Update** button is highlighted
and reads **Update available**. Turn on **Automatically update GeoIP database**
to install newer editions automatically. The setting is off by default, and a
failed download leaves the existing database in place.

The current-region shortcuts use Home Assistant's configured country and home coordinates. Resolving those coordinates to a province/state uses an online OpenStreetMap Nominatim request, cached for 12 hours. This is separate from local lookups of incoming IP addresses.

Reverse-DNS names shown in notifications are separate from GeoIP. Public-address PTR records are resolved through Cloudflare DNS-over-HTTPS, while private and local addresses use Home Assistant's local resolver. Results are cached for 10 minutes.

### Public Region Lock

Public Region Lock has an on/off checkbox and a saved list of countries or provinces/states. Enter an ISO country code such as `CA`, or a subdivision code such as `CA-NL`, set its failed-login threshold, then select **Add**. Adding an existing code updates its threshold. Edit an existing row and select its **Apply** button to save changes, or **Remove** to delete it. Quick-add buttons use Home Assistant's detected current country or province/state.

Turn on **Enable Public Region Lock** and confirm to activate the list. This is a restrictive policy: public IPs outside every listed region, including unknown locations, are blocked. Allowed IPs, local/private traffic, Home Assistant's internal access paths, and the **Protect integration callbacks** option are still respected.

Turning the lock off saves immediately and retains the list, but disables both its access restriction and regional retry overrides. Other IP bans and the global failed-login threshold are unchanged. Turn the lock off before removing the last region. An empty list cannot be enabled. Enabling or changing an active restriction requires confirmation and a working GeoIP database.

To automate this setting, call the administrator-only
`ip_ban_manager.set_public_region_lock` action with `enabled: false` before
travel and `enabled: true` to restore the saved restrictions. The action does
not change your regions, and enabling still requires a working GeoIP database
and at least one saved region.

You can list several provinces/states, such as `CA-NL` and `CA-ON`. Adding a province
when its whole country is already listed asks to replace the country rule. Adding
the whole country back asks to replace its province rules. Cancel leaves the list
unchanged; other countries and sibling provinces are preserved.

Zero disables automatic login bans for that matching region, not its access
restriction. GeoIP locations are approximate, so a legitimate user's ISP may be
located in a different region.

Existing single-region settings retain their original access boundary when converted to a list. Manual backups include the list and enabled state. New backups use format 3 to prevent older integration versions from silently ignoring these rules; format 1 and 2 backups remain importable.

## Emergency Disable

If you accidentally lock yourself out with IP Ban Manager settings, disable only this integration with either emergency path, then restart Home Assistant.

Create this empty file:

```text
/config/ip_ban_manager.disabled
```

Or add this to `configuration.yaml`:

```yaml
ip_ban_manager: disabled
```

When either path is active, IP Ban Manager skips its runtime hooks, panel, services, sensors, managed blocked networks, and default-deny handling. Home Assistant will show a Repair warning until you remove the file or YAML key and restart.

This does not uninstall the integration or remove Home Assistant's native exact bans from `ip_bans.yaml`. Rules already synchronized to NPM also remain on the proxy; the emergency switch cannot remove those while the integration is disabled.

## Services

IP Ban Manager adds services for scripts and automations. Calls made by signed-in
users require an administrator account; internal automation calls continue to work
without a user context.

All action names below use the `ip_ban_manager.` prefix.

| Action | Required data | Purpose |
| --- | --- | --- |
| `add_ip_ban` | `ip_address` | Ban one IPv4 or IPv6 address. |
| `remove_ip_ban` | `ip_address` | Remove one exact ban and its failed-login counter. |
| `remove_all_ip_bans` | `confirm: true` | Clear all exact bans. |
| `add_allowlist_network` | `network` | Allow an IP, CIDR, wildcard range, or DNS hostname. |
| `remove_allowlist_network` | `network` | Remove an allowed entry. |
| `add_blocked_network` | `network` | Block a CIDR or wildcard range. |
| `remove_blocked_network` | `network` | Remove a managed network block. |
| `update_geoip` | None | Download or update the local GeoIP database. |
| `export_config` | None | Save the on-disk YAML backup. |
| `import_config` | None | Restore the on-disk YAML backup. |

Adding a ban updates Home Assistant's live ban manager and persists to `ip_bans.yaml`. Removing a ban updates the live ban manager, clears that IP's failed-login counter, and rewrites `ip_bans.yaml`. Clearing every ban requires `confirm: true`.

## Automation Events

IP Ban Manager fires small, stable Home Assistant events you can use in automations:

For a ready-made mobile-app automation, import the IP Ban Manager security notifications blueprint:

[![Open your Home Assistant instance and show the blueprint import dialog](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fraw.githubusercontent.com%2FWheemer%2Fip-ban-manager%2Fmain%2Fblueprints%2Fautomation%2Fip_ban_manager%2Fip_ban_manager_notifications.yaml)

- `ip_ban_manager_ip_banned` — after an exact IP ban is written (`ip_address`, `source`)
- `ip_ban_manager_ip_unbanned` — after an exact IP ban is removed (`ip_address`, `source`)
- `ip_ban_manager_login_failed` — when IP Ban Manager would show a failed-login notification (`ip_address`, `message`, `source`); it respects the notification settings and per-address allowlisted-login silencing.
- `ip_ban_manager_login_threshold_reached` — after an automatic ban is written for a source that reached its threshold (`ip_address`, `attempts`, `threshold`, `source`)
- `ip_ban_manager_allowlisted_login_escalated` — when repeated allowlisted-login failures cross the escalation threshold (`ip_address`, `attempts`, `source`)
- `ip_ban_manager_allowlist_network_added` / `ip_ban_manager_allowlist_network_removed` — allowlist changes (`network`, `source`)
- `ip_ban_manager_blocked_network_added` / `ip_ban_manager_blocked_network_removed` — blocked-network changes (`network`, `source`)

`source` is one of `auto`, `panel`, `service`, or `setup`. Successful **state changes** (ban/unban, allowlist/blocked-network mutations, GeoIP updates) also appear in the Home Assistant logbook. Threshold and escalation events are automation signals only and do not write logbook entries.

Example automation trigger:

```yaml
trigger:
  - platform: event
    event_type: ip_ban_manager_ip_banned
    event_data:
      ip_address: "203.0.113.10"
action:
  - service: ip_ban_manager.remove_ip_ban
    data:
      ip_address: "{{ trigger.event.data.ip_address }}"
```

On startup, IP Ban Manager also reconciles Home Assistant's exact ban list against
explicit IP/network Allowed IPs. A matching ban written before protection loaded
is removed after setup unless **Bans inside Allowed IPs** is enabled. Resolving a
DNS allowlist hostname to an exactly banned address does not remove that ban.

## Diagnostic Sensors

IP Ban Manager adds numeric diagnostic sensors with detailed attributes:

These entity attributes follow Home Assistant's normal entity permissions, not
the panel's administrator-only access. Users who can read these entities can
also read their address and network attributes.

- `sensor.ip_ban_manager_active_bans`
- `sensor.ip_ban_manager_allowlisted_networks`
- `sensor.ip_ban_manager_blocked_networks`
- `sensor.ip_ban_manager_failed_login_sources`

## Notes For Existing Users

- Old Ban Allowlist config entries and installed files are never removed by IP Ban Manager.
- After migrating, remove the old integration manually and restart Home Assistant.
- The installed integration files belong in `custom_components/ip_ban_manager`.
- Release details are in [CHANGELOG.md](../CHANGELOG.md).
