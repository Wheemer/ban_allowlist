# Changelog

## v1.12.1

### 🛠️ Migration

- Make importing Allowed IPs from Ban Allowlist opt-in, with a preview before anything is copied.
- Leave the original integration's files and entries untouched. A Home Assistant Repair reminds users to remove the old integration themselves.

## v1.12.0

### 🔐 Remote access

- Add opt-in client certificate exceptions for Nginx Proxy Manager and Home Assistant Link. A verified certificate can satisfy the default-deny IP allowlist requirement; normal sign-in and other blocking rules still apply.
- Set up NPM device certificates from the panel on your local network, with feedback when downloading the certificate or copying its password.
- View enrolled devices and manage their exceptions individually. Compatible Companion app requests can supply the registered phone name automatically.

### 🛠️ Reliability

- Make allowlist changes atomic and improve incoming activity handling.
- Enable the Home Assistant Link certificate setup repair when additional configuration is needed.
- Update uv to 0.13.13 and the setup-uv GitHub Action to 10.4.2.

## v1.11.7-1

### 🔐 Remote access

- Add an opt-in exception to the IP allowlist requirement for Home Assistant Link connections with a verified client certificate. Requires Home Assistant 2026.12 or later; normal sign-in and other blocking rules still apply.

### 🛠️ Maintenance

- Remove redundant copies of the integration icon.
- Update uv to 0.13.13 and the setup-uv GitHub Action to 10.4.2.

## v1.11.6

### 🛠️ Maintenance

- Enable all HACS validation checks in preparation for default catalog submission.
- Update uv to 0.13.10, CodeQL actions to 4.39.5, and the Renovate action to 46.3.15.

## v1.11.5

### 🛡️ Access protection

- Prevent panel changes to Public Region Lock from locking out the administrator making the change.
- Restore local access rules if proxy cleanup fails. Keep NGINX Proxy Manager authorization fail-closed when overloaded.
- Show amber warnings when turning off Public Region Lock, default-deny access, or automatic bans, or when disabling or narrowing NGINX Proxy Manager protection.

### 💾 Settings

- Confirm settings saves and restores only after the settings are written to disk.

### 🛠️ Compatibility

- Make DB-IP update checks use the same DNS fallback as downloads, and remove a deprecated Home Assistant recorder import.

## v1.11.4

### 💾 Live settings

- Move live settings into Home Assistant's internal storage. Existing settings migrate automatically without disabling restrictions. Manual Export and Restore are unchanged.

### 🌍 Public Region Lock

- Add an administrator-only action to enable or disable Public Region Lock from automations without changing the saved regions.

## v1.11.3

### 💾 Live settings

- Migrate existing settings to a private live settings file and automatically load it on startup and reinstall.
- Restore enabled restrictions on reinstall and post a notice in Home Assistant. Manual export and restore remain separate.

### 🛠️ Maintenance

- Update uv to 0.13.9 and refresh the pinned setup-uv, Dependency Review, CodeQL, and OpenSSF Scorecard actions.

## v1.11.2

### 🔧 NGINX Proxy Manager

- Detect the NGINX Proxy Manager add-on using Home Assistant's installed add-on list instead of the deprecated Supervisor token API.

## v1.11.1

### 🌍 GeoIP database updates

- Check for new DB-IP City Lite editions in the background after the first download. The existing button highlights when an update is available.
- Add opt-in automatic updates that keep the current database if a replacement fails validation.

### 🔔 Notification links

- Open Blocking from ban alerts, Activity from failed-login alerts, and Allowed IPs when silencing alerts for an allowlisted address.

### 🛡️ Localhost defaults

- Include IPv4 and IPv6 loopback in the Localhost preset and add the IPv6 address once on eligible existing installs, respecting explicit network blocks and later removals.

## v1.11.0

### 🎨 A more compact panel

- Tighten desktop layouts, keep non-Activity tabs in two columns, and move configuration backups into Settings.
- Use compact icon actions with hover and keyboard-focus tooltips on desktop, while retaining larger labeled controls on touch devices.
- Save switches immediately and valid login-attempt/history-retention edits on blur or Enter. Region rules keep their own Apply controls and risky changes still require confirmation.
- Show the setting and saved value in bottom toasts, preserve failed edits and field errors, and prevent unrelated successful saves from hiding an error.
- Improve keyboard focus, screen-reader labels, touch targets, region-removal confirmations, and pending-save feedback.

### ⚡ Faster loading and GeoIP

- Open the panel with local content first, then add optional activity, discovery, and location details without interrupting edits.
- Share concurrent location lookups and reuse authoritative GeoIP network records with bounded caches.
- Move cold NPM regional authorization lookups off the event loop, sharing duplicate work and limiting outstanding lookups without allowing traffic through on overload.
- Validate GeoIP downloads before and after replacement, retain the previous database, and restore it if replacement checks fail.
- Safely finish active GeoIP reads before closing an old database reader.

### 🌐 NGINX Proxy Manager recovery

- Automatically retry temporary synchronization and token-renewal outages, while keeping permanent errors visible.
- Preserve editable proxy-host and Custom Location settings, exclude response-only metadata, and handle empty location lists consistently.
- Distinguish expired credentials from permission errors, recover invalid saved authorization secrets, and report failed disable operations.
- Keep token and policy failures separate so recovery clears only the problem that actually recovered. Preserve the original error if rollback checks also fail.

### 🛡️ Protection and runtime reliability

- Activate ban hooks earlier during startup and suppress normal startup warnings without hiding persistent failures.
- Prevent disabling GeoIP while regional rules still require it, including through the older Configure form.
- Preserve deliberate exact bans when a DNS allowlist hostname resolves to the same address, and report the conflict rather than silently removing the ban.
- Normalize mapped IPv6 bans consistently across management and restore paths, reject ambiguous numeric DNS entries, and bound concurrent hostname-resolution work.
- Drain active integration operations before Python reload, refresh imported helpers and constants, and restore previous module bindings if reload fails.
- Use generic unavailable responses during reload instead of returning internal exception text.
- Preserve activity received while history loads, protect unread history after storage errors, and avoid unnecessary sorting and cache sweeps during panel updates.

### 📚 Documentation and maintenance

- Complete translated discovery, backup, and DNS guidance, and update the README and panel examples.
- Include a SHA-256 checksum alongside the downloadable integration ZIP.
- Update uv to 0.13.8 and Renovate's GitHub Action to 46.3.14, with development tooling aligned to supported Home Assistant versions.

## v1.10.4-3

### 🛡️ Safer configuration

- Prevent GeoIP from being disabled through the older Configure form while regional rules still require it.
- Keep deliberate exact bans when a DNS allowlist hostname resolves to the same address during startup.
- Normalize older mapped IPv6 ban entries and reject hexadecimal numeric addresses entered as DNS names.

### 🌐 NGINX Proxy Manager

- Exclude response-only custom-location metadata from updates while preserving editable host settings.
- Distinguish permission errors from expired credentials, recover invalid saved authorization secrets, and retry only temporary token-renewal failures.
- Preserve the original error when rollback checks fail and clear stale Repairs after recovery or backup restoration.

### 🔧 Runtime reliability

- Probe GeoIP records before replacing a working database and share concurrent local-region lookups.
- Refresh imported Python bindings during reload and drain owned migration, DNS, and location work during unload.
- Preserve unread activity history after unexpected storage failures and avoid re-sorting it on every panel refresh.

### 🎨 Panel and translations

- Confirm region removals while Public Region Lock is enabled, save numeric settings independently, and retain validation errors across redraws.
- Improve late-save reconciliation, saved-value feedback, keyboard focus, screen-reader labels, and touch targets.
- Complete discovery, backup, and DNS guidance translations and correct the Allowed IPs example image.

## v1.10.4-2

### 🛡️ Protection and recovery

- Activate ban hooks earlier during startup and report genuine health failures without lingering warnings after unload.
- Apply NPM authorization decisions against current allowlists, region rules, exact bans, and the GeoIP database instead of retaining stale cached decisions.
- Preserve NPM custom locations and host settings during synchronization, avoid overwriting concurrent edits during rollback, and improve automatic recovery and authentication diagnostics.
- Prevent pending proxy actions from writing into a replacement runtime after unload/reload.

### 🔧 Reliability

- Reconcile failed or late setting saves, show persistent field errors, and improve keyboard and screen-reader feedback.
- Validate GeoIP downloads before replacement, retain a working database after invalid downloads, and bound DNS and location lookup work.
- Protect Home Assistant internal addresses during bulk ban replacement and backup restoration, with consistent IPv4/IPv6 normalization.
- Preserve activity received while history loads, expose storage failures, and prevent internal management requests from appearing as visitor activity.
- Correct translated allowlist guidance and Activity text.

### 🛠️ Maintenance

- Update uv to 0.13.8 and Renovate's GitHub Action to 46.3.14.

## v1.10.4-1

### 🎨 Panel refinements

- Make the existing panel more compact, with two-column desktop layouts and Backup moved into Settings.
- Use icon actions with hover and keyboard-focus tooltips on mouse-driven desktops, while retaining larger labeled controls on touch devices.
- Save switches immediately and valid login-attempt/history-retention edits on blur or Enter. Keep confirmations for risky changes and show the saved setting and value in bottom toasts.
- Improve row outlines, contrast, keyboard focus, mobile menu access, and switch labels across supported Home Assistant versions.

### ⚡ Faster opening

- Show local panel content first, then load optional NPM activity, discovery, and location details in the background without interrupting edits.

### 🔧 Reliability

- Prevent transient health warnings from appearing during normal integration startup while retaining checks for real failures.
- Retry background NPM synchronization after temporary outages, with bounded backoff and cleanup when disabled or unloaded.
- Refresh NPM recovery status after either edge-protection or all-domain settings fail.

## v1.10.3

### 🔧 Blocking fixes

- Save exact IP bans when the address is already rejected by Public Region Lock or default-deny rules, so the ban remains effective if those restrictions are later relaxed.
- Stop Block clicks from creating phantom incoming activity for the target IP using the administrator's management request.

### 🛠️ Maintenance

- Update uv to 0.13.7, setup-uv to 10.3.3, CodeQL to 4.39.3, and Renovate's GitHub Action to 46.3.13.

## v1.10.2

### 🌐 IPv6 upgrade fix

- Restore local hostname access for eligible existing installations by migrating detected IPv6 link-local networks into visible Allowed IPs entries.
- Respect custom allowlists and explicitly blocked networks. Removing the migrated allowance remains effective after reloads and backup restores.

## v1.10.1

### 🔧 NGINX Proxy Manager

- Use the Home Assistant proxy host's forward address for regional authorization, preventing timeouts when NPM runs on a separate machine and Home Assistant reports an internal container IP.
- Keep regional protection active across resyncs. A separate Home Assistant origin override is available for setups that need it.

## v1.10.0

### 🎨 Redesigned panel

- Organize controls into Activity, Allowed IPs, Blocking, Notifications, Settings, and Backup tabs, with clearer sections and a compact version footer.
- Keep unsaved edits when switching tabs or receiving live activity updates.
- Unify button sizing, hover and keyboard-focus feedback, confirmation dialogs, and disabled states. Apply becomes active only when its section has changes; Allowed IPs Add stays inactive until an entry is typed.
- Distinguish blocking actions, removals, and backup transfers with restrained, consistent styling.

### 🛡️ Region controls

- Confirm replacement when switching between a whole country and its provinces/states, rather than keeping overlapping rules that defeat the narrower restriction.
- Keep sibling provinces and unrelated countries unchanged, and reject stale replacement confirmations.

### 🕒 Activity history

- Configure history retention from 1 to 168 hours in Settings, with the existing 24-hour default and 1,000-event limit.
- Include retention in configuration backups and explain the effect of shortening the history window.

### 🔧 Compatibility and maintenance

- Require Home Assistant 2026.4.0 or newer for this panel generation.
- Load each panel build using a distinct filename and component identity so updated controls do not require a manual hard refresh.
- Update panel translations, the pinned Hassfest action, and uv to 0.13.6.

## v1.9.7

### 🛡️ Policy reliability

- Prevent concurrent ban changes and cancelled file writes from leaving active bans and `ip_bans.yaml` inconsistent.
- Queue NGINX Proxy Manager updates instead of interrupting rules being applied, and restore prior settings when configuration or backup application fails.
- Keep HTTP requests from reloading shared Python modules mid-request; correct setup-failure cleanup, integration unload, and shutdown handling.

### 🌐 Allowlists and GeoIP

- Limit internal self-protection to identified addresses instead of silently exempting entire networks. Broader local allowances remain visible in Allowed IPs.
- Expire stale DNS allowlist results after a five-minute grace period, resolve restored hostname entries immediately, and synchronize their addresses to NPM.
- Bound reverse-DNS and location caches, coordinate GeoIP reader replacement, and prepare region enforcement before applying it at startup.

### 🔔 Notifications

- Respect global notification muting for allowlisted login alerts.
- Silence and dismiss only the matching address's notification, including older encoded action links.
- Correct repeated-login headings and avoid recreating unchanged notifications.

### 🔧 Maintenance

- Clarify the README's setup, Apply controls, traffic visibility, backup recovery, and GeoIP behavior.
- Update uv to 0.13.5 and pinned automation dependencies, including CodeQL 4.39.1, Scorecard 2.5.0, setup-python 7.1.0, setup-uv 10.3.2, Renovate 46.3.10, and Hassfest.

## v1.9.6

IP Ban Manager 1.9.6 expands the optional blocked-request view.

### Improved

- **Blocked request activity:** enabling **Show blocked requests** now displays recorded policy-denied requests in Incoming Activity, including the source IP, reason, method, and path.
- Blocked-request records remain privacy-sanitized, rate-limited, and bounded.
- The default activity view remains limited to requests allowed through the active policy.

## v1.9.5

IP Ban Manager 1.9.5 clarifies DNS and DDNS hostname allowlist support across the user-facing documentation.

### Improved

- Allowed IPs guidance now explicitly identifies DNS/DDNS hostnames as supported entries and explains that they are forward-resolved and refreshed in the background.
- Config-flow text, panel help, allowlist service descriptions, the README, and all shipped translation overlays now use consistent hostname guidance.

## v1.9.4

IP Ban Manager 1.9.4 adds DNS hostname entries to the live allowlist.

### Added

- Allowed IPs now accept DNS hostnames, including DDNS names used by changing mobile or remote connections.
- Hostnames are forward-resolved for IPv4 and IPv6 in the executor and refreshed in the background without blocking Home Assistant's request path.
- Last-known successful addresses remain trusted during a temporary DNS lookup failure, while unresolved new hostnames never widen access.

### Fixed

- Incoming Activity filtering now uses the same resolved hostname allowlist as request enforcement.

## v1.9.3

IP Ban Manager 1.9.3 keeps Incoming Activity limited to requests that passed the active access policy.

### Fixed

- Blocked exact IPs, blocked networks, default-deny traffic, internal policy denials, and disallowed public-region requests no longer appear in Incoming Activity Recent or History.
- NGINX Proxy Manager activity is filtered before it is stored, preventing rejected edge requests from being recorded as incoming activity.

### Maintenance

- Updated the pinned pre-commit isort hook and Home Assistant action digest.

## v1.9.2

IP Ban Manager 1.9.2 adds an opt-in mobile notification scope for every failed login attempt.

### Added

- Added a **Notify on any failed login attempt** option to the mobile notification blueprint, using Home Assistant's native failed-login message.
- Added the `ip_ban_manager_login_failed` automation event with the failed address and native notification message.

### Fixed

- The failed-login automation event now follows IP Ban Manager notification settings, including global notification muting and per-address allowlisted-login silencing.

## v1.9.1

IP Ban Manager 1.9.1 keeps Incoming Activity focused on requests that reached the protected service and adds a ready-made mobile notification automation.

### Added

- Added a Home Assistant blueprint for mobile-app notifications on bans, ban-threshold events, and repeated allowlisted login failures.

### Fixed

- Removed NGINX Proxy Manager and Home Assistant policy-denied requests from Incoming Activity Recent and History views. Requests rejected with HTTP 403 no longer appear as if they were allowed through.

## v1.9.0

IP Ban Manager 1.9.0 adds lightweight NGINX Proxy Manager edge authorization and a clearer, more reliable incoming-activity view.

### Added

- Added compact NGINX Proxy Manager authorization for public-region protection without uploading large country CIDR lists to each host.
- Added bounded authorization caching and request-miss limiting for low-powered Home Assistant installations.
- Added grouped Recent and History activity views with allowlisted sources excluded from the panel.

### Fixed

- Fixed **Clear history** so old NGINX Proxy Manager log entries are not immediately imported again after being cleared.
- Fixed NGINX Proxy Manager authorization route registration during integration reloads.
- Renamed the activity section to **Incoming Activity** so the heading describes both tabs.

## v1.8.9

IP Ban Manager 1.8.9 adds bounded incoming activity history and improves NGINX Proxy Manager setup and connection handling.

### Added

- Added Recent and 24-hour History views for incoming requests observed by Home Assistant and connected NGINX Proxy Manager hosts.
- Added bounded, sanitized activity storage that excludes credentials, headers, cookies, tokens, query strings, and fragments.
- Added Supervisor detection for installed NGINX Proxy Manager apps, with a local Home Assistant address suggestion on OS and Supervised installations.

### Improved

- NGINX Proxy Manager activity is limited to hosts managed by IP Ban Manager and labels 403 responses as possible edge-policy denials without overstating the exact rule that matched.
- NGINX Proxy Manager and Supervisor HTTP responses are now closed through async context managers, improving connection reuse and reload behavior.
- Malformed activity cache data is treated as stale and refetched instead of interrupting panel loading.

## v1.8.8

IP Ban Manager 1.8.8 keeps panel feedback visible through Home Assistant panel replacement and follows Home Assistant's configured date format.

### Fixed

- **Persistent panel feedback:** success and error toasts now survive sidebar panel re-registration and remain visible for their intended duration.
- **Localized dates:** panel dates now follow Home Assistant's configured `DMY`, `MDY`, or `YMD` order, server time zone, and 12/24-hour time preference.

### Maintenance

- Updated `uv` to 0.12.19 and refreshed the pinned GitHub Actions used for testing, security analysis, integration validation, and repository automation.

## v1.8.7

IP Ban Manager 1.8.7 expands NGINX Proxy Manager coverage and hardens state-changing operations across the integration.

### Added

- Added an optional **Protect all NPM domains** setting that applies managed rules to every active NGINX Proxy Manager host, including hosts added later.
- Added fully localized, outcome-aware panel messages that identify changed settings and affected addresses, networks, and regions, while reporting when no change was needed.

### Improved

- NGINX Proxy Manager synchronization now reconciles managed blocks across multiple hosts, removes stale managed blocks, preserves unrelated advanced configuration, and rolls back every affected host if an update fails.
- The panel now uses independent desktop columns to avoid large vertical gaps, keeps NPM actions aligned with the rest of the interface, and suggests a local Home Assistant address for NPM connections.
- All 25 non-English panel locales include native strings for all-domain NPM protection and no-change feedback.

### Fixed

- Exact-ban changes are serialized and transactional, restoring live state if writing `ip_bans.yaml` fails or is cancelled.
- Signed-in service calls now require a Home Assistant administrator while internal automations continue to work normally.
- Browser backup uploads are limited to 1 MB before parsing.
- Integration unload now cancels and awaits NPM, GeoIP, and cleanup work so reloads cannot leave stale background tasks behind.

## v1.8.6

IP Ban Manager 1.8.6 adds focused blocked-request diagnostics and refines the live panel.

### Added

- Added an optional **Log blocked requests** troubleshooting control that records the effective client IP, enforcement reason, HTTP method, and query-free path when Home Assistant rejects managed traffic.
- Repeated diagnostic entries are rate-limited per address and reason, and the in-memory throttle state is bounded to prevent untrusted traffic from growing it indefinitely.
- Configuration backups preserve the diagnostics setting while older backups leave the current setting unchanged.

### Improved

- Moved blocked-request logging into its own neutral **Troubleshooting** area so it is clearly separate from normal operating controls.
- Aligned Public Region Lock with the panel's standard card and row layout while keeping its enable control clearly emphasized.

### Fixed

- Runtime reloads now preserve Home Assistant storage-key identity while loading blocked-request diagnostics before dependent enforcement code.

## v1.8.5

IP Ban Manager 1.8.5 adds editable Public Region Lock rules and hardens NGINX Proxy Manager synchronization and recovery.

### Added

- Public Region Lock now uses an editable list of countries and provinces/states, with an on/off control, per-region failed-login thresholds, and quick-add controls for Home Assistant's detected current location.
- Existing single-region settings migrate without widening their original access boundary, and backup format 3 preserves the new region list and enabled state.

### Fixed

- Backup save/download and restore/upload now include NGINX Proxy Manager connection settings, selected host, edge-protection state, and API token. Older backups preserve the existing NPM connection.
- Restoring a disabled or different NPM connection cleans up the previous enabled host before replacing its settings. Service-based restores now synchronize NPM too.
- NGINX Proxy Manager can now be disabled or disconnected after its managed rules have already been removed, without attempting an unnecessary proxy-host update.
- NPM Custom Location conflicts are detected before synchronization changes the proxy host. Failed NGINX activation is recognized even when NPM returns HTTP 200, and IP Ban Manager restores the previous working policy without overwriting concurrent owner changes.
- Disabling edge protection after a Custom Location conflict removes only IP Ban Manager's managed block, preserves the user's Custom Locations and other proxy-host settings, and allows NGINX to bring the host online again.
- NPM authentication is renewed before expiry. If sign-in is required, reconnecting preserves the selected host and policy instead of trying to disable the old connection first.
- NPM errors now include the API's error message instead of only a generic HTTP status, and the panel immediately exposes the recovery sign-in form when authentication fails.
- Automatic synchronization skips proxy-host updates when the managed rules have not changed.

## v1.8.4.4

### Fixed

- Backup save/download and restore/upload now include NGINX Proxy Manager connection settings, selected host, edge-protection state, and API token. Older backups preserve the existing NPM connection.
- Restoring a disabled or different NPM connection cleans up the previous enabled host before replacing its settings. Service-based restores now synchronize NPM too.
- NGINX Proxy Manager can now be disabled or disconnected after its managed rules have already been removed, without attempting an unnecessary proxy-host update.
- NPM errors now include the API's error message instead of only a generic HTTP status.
- Automatic synchronization skips proxy-host updates when the managed rules have not changed.

### Known issue

- The original HTTP 400 reported after adding an NPM Custom Location is still under investigation. This pre-release improves recovery and exposes the error details needed to diagnose it; it does not claim to resolve every cause of HTTP 400.

## v1.8.4.3

### Fixed

- Fixed a recursive failed-login handler that could interrupt login processing after reloading the integration's Python modules.

### Dependency updates

- **uv:** 0.12.9 to 0.12.13.
- **isort:** 8.0.1 to 9.0.1, with the required import-formatting adjustment.
- **setup-uv action:** 10.0.1 to 10.1.0.
- **CodeQL action:** 4.37.9 to 4.38.0.
- **Renovate action:** 46.2.5 to 46.3.1.
- Updated the **Home Assistant Hassfest action** to its newer pinned revision.
- Expanded **Renovate monitoring** to include Python test requirements and pre-commit hooks that were previously missed.

## v1.8.4.2

IP Ban Manager 1.8.4.2 keeps required Home Assistant callback routes reachable without weakening ordinary access restrictions.

### Fixed

- Protected Home Assistant OAuth exchanges and registered webhook callbacks from managed network, default-deny, and GeoIP region rules when **Protect integration callbacks** is enabled.
- Protected named callback routes only when their integration is loaded, so unused Alexa, Google Assistant, Fitbit, Telegram, Loqed, and HTML5 routes are not opened unnecessarily.
- Mirrored the same callback protection into NGINX Proxy Manager edge rules while preserving explicit exact IP bans.

## v1.8.4.1

IP Ban Manager 1.8.4.1 fixes translated backup controls and tightens NGINX Proxy Manager cleanup.

### Fixed

- Backup controls now switch to a single-column layout when translated labels need more room, preventing text and buttons from overlapping.
- NGINX Proxy Manager disconnect now refreshes an expired API token before removing managed rules.
- Applying NGINX Proxy Manager edge protection no longer schedules an immediate redundant synchronization.
- Malformed unrelated NGINX Proxy Manager access-list records no longer interrupt legacy managed-list cleanup.

## v1.8.4

IP Ban Manager 1.8.4 adds optional NGINX Proxy Manager edge enforcement and region-specific failed-login thresholds.

### Added

- Connect an NGINX Proxy Manager instance and select the exact proxy host serving Home Assistant.
- Mirror Allowed IPs, exact IP bans, blocked networks, and default-deny rules to a managed NPM advanced-config block.
- Synchronize NPM automatically when managed rules change, with a clean disconnect control in the live panel.
- Set a different failed-login threshold for the country or province/state selected by Public Region Lock.

### Improved

- Preserve unrelated NPM proxy-host configuration and store an API token instead of the account password.
- Localized the new NPM and regional-threshold controls across all 26 supported panel languages.
- Completed translations for Public Region Lock and callback-protection controls that previously fell back to English.
- Declared Home Assistant Recorder as an optional integration dependency for recorder-backed status data.

## v1.8.3.9

IP Ban Manager 1.8.3.9 restores the explicit GeoIP database download flow.

### Fixed

- Applying options no longer starts a hidden GeoIP database download when the database is missing.
- The GeoIP database action now shows immediate in-progress feedback and uses a longer request timeout.
- The panel wording now points users to the visible database action instead of implying Apply will install the database.

## v1.8.3.8

IP Ban Manager 1.8.3.8 fixes Home Assistant statistics repair warnings for the diagnostic count sensors.

### Fixed

- Removed the empty sensor unit from IP Ban Manager diagnostic count sensors so existing installs do not get unit-change repair warnings.
- Kept the sensors numeric by retaining their measurement state class and integer native values.

## v1.8.3.7

IP Ban Manager 1.8.3.7 tightens the live panel and GeoIP access controls added after 1.8.3.6.

### Fixed

- The live panel version label now stays visible after Home Assistant serves the versioned panel script.
- Config-entry reloads no longer lose IP Ban Manager runtime keys after hot-loading updated source files.
- Panel save and import/export actions now show bottom-right toast feedback instead of a page-level status block.
- Error toast feedback now matches the success toast styling with a red background and exclamation badge.

### Changed

- Added Public Region Lock panel controls for country or province/state GeoIP access limits.
- Added callback-route protection so Home Assistant webhook callback routes can pass managed blocking rules.
- Updated panel and integration translations for the new controls.

## v1.8.3.6

IP Ban Manager 1.8.3.6 is a maintenance hotfix for repository automation and test tooling. No user-facing behavior changes are included.

### Maintenance

- Updated `renovatebot/github-action` to `v46.2.4`.
- Updated the repo `uv` tool version to `v0.12.5`.
- Refreshed pinned GitHub Actions.
- Regenerated the Linux test dependency lock.
- Expanded startup/status test coverage.

## v1.8.3.5

IP Ban Manager 1.8.3.5 closes a startup race where Home Assistant could write an exact ban for an allowlisted address before IP Ban Manager finished loading, and tightens the notification rewrite pass for same-turn Home Assistant login notices.

### Fixed

- Startup now reconciles Home Assistant's exact ban list against Allowed IPs after IP Ban Manager loads. If an allowlisted tablet or dashboard is banned during early Home Assistant startup, IP Ban Manager removes that exact ban automatically unless **Bans inside Allowed IPs** is enabled.
- Startup reconciliation rewrites `ip_bans.yaml`, clears the matching failed-login counter, dismisses the matching Home Assistant HTTP ban/login notification, and records a normal `ip_ban_manager_ip_unbanned` event with `source: setup`.
- Home Assistant login notifications created later in the same event-loop turn are rewritten again, so branded notification formatting, GeoIP details, and action links are less likely to be missed.
- Rebuilt login notifications now strip stale generated location/attribution details before recalculating them.

### Changed

- README automation examples now use the actual `ip_ban_manager.remove_ip_ban` service and document `source: setup` for startup reconciliation events.

## v1.8.3.4

IP Ban Manager 1.8.3.4 tightens failed-login notification identity and location labels so public addresses use external PTR lookups and GeoIP output is compact but still readable.

### Fixed

- Public reverse-DNS labels now use DNS-over-HTTPS instead of the Home Assistant host resolver, avoiding local resolver quirks in failed-login notifications.
- Failed-login notifications show the numeric source address first, with reverse DNS shown as separate detail instead of making the PTR hostname look like the source identity.
- GeoIP location labels now include subdivision/region detail when the local DB-IP database provides it.
- GeoIP locations now prefer compact labels such as `Channel-Port aux Basques, NL, CA`, while keeping full subdivision names outside country-safe abbreviation fallbacks.

## v1.8.3.3

IP Ban Manager 1.8.3.3 fixes branded Home Assistant HTTP login notifications so location labels and action links match the actual source address.

### Fixed

- Rewritten Home Assistant `http-login` notifications now include GeoIP location details when local GeoIP is enabled and the address is found in the local database.
- Public or otherwise non-allowlisted failed-login notifications no longer receive the allowlisted **Don't show for this address again** action.
- Stale notification action links are stripped before notification headings and links are rebuilt, so an old bad link cannot keep a rewritten notification in the wrong mode.

## v1.8.3.2

IP Ban Manager 1.8.3.2 makes safe-default allowlists fully visible: detected local access paths and relevant Home Assistant container/Supervisor paths are written into Allowed IPs where users can review, edit, and back them up.

### Changed

- First-run setup with **Detected local/internal network(s)** selected now stores localhost, detected local networks, and detected internal container/Supervisor entries in the allowlist immediately.
- Configure uses the same shared detection path, so adding safe defaults later adds the same visible entries.
- Existing entries that clearly came from safe defaults now gain newly detected internal entries on setup/reload without duplicating equivalent existing entries.

### Fixed

- Home Assistant Container installs can add the default Docker bridge gateway (`172.17.0.1/32`) as a visible allowlist entry when that bridge is detected.
- Home Assistant OS/Supervised installs can add the Supervisor Docker parent network (`172.30.0.0/16`) as a visible allowlist entry when Supervisor/internal adapters are detected.

## v1.8.3.1

IP Ban Manager 1.8.3.1 is a stable hotfix release for repository security hardening and two small runtime safety fixes.

### Fixed

- Restricts live-panel translation loading to bundled locale files instead of resolving arbitrary locale paths.
- Requires TLS 1.2 or newer for the manual GeoIP database download fallback.

### Changed

- Pins GitHub Actions to immutable commit SHAs.
- Tightens workflow token permissions and release-asset upload credentials.
- Adds CodeQL, Scorecard, Renovate, and repository security reporting configuration.

## v1.8.3

IP Ban Manager 1.8.3 is an internal cleanup release that keeps the 1.8.x behavior intact while making the integration easier to maintain and safer to review.

### Changed

- Split shared runtime keys, config-entry helpers, file handling, GeoIP, reverse DNS, metrics, YAML disable handling, internal network detection, panel asset serving, HTTP patches, notifications, panel/API views, ban operations, network policy, backup/import, legacy cleanup, health checks, services, and status payloads out of the main integration module.
- Kept the existing panel registration, notification, ban-management, backup/import, GeoIP, and service behavior wired through the same public integration surface.
- Split the large setup regression test file into focused module-level test files and updated monkeypatch targets to patch the extracted modules directly.

### Validation

- Full Linux Home Assistant custom-component test suite passes.
- Formatting, lint, and type checks pass on the refactored files.

## v1.8.2

IP Ban Manager 1.8.2 removes startup event-loop blocking warnings reported on Home Assistant Core 2026.8 beta by moving bundled panel translation and nearby panel file metadata loading into Home Assistant executor jobs.

### Fixed

- Loads bundled live-panel translation JSON through `hass.async_add_executor_job()` instead of reading files directly in async request and Repair-update paths.
- Serves `panel.js` and builds the versioned panel URL without synchronous file reads or `stat()` calls in the event loop.
- Moves panel backup and GeoIP file metadata checks used by the live status payload off the event loop.

## v1.8.1

IP Ban Manager 1.8.1 fixes a blank live panel after upgrading from 1.7.x to 1.8.0, when Home Assistant still held the old panel registration instead of the versioned `panel.js?v=…&t=…` module URL introduced in 1.8.0.

### Fixed

- Removes stale frontend panel registrations before registering the current panel so HACS upgrades pick up the versioned module URL.
- Shows **Loading…** in the panel shell immediately instead of a blank content area before the first status request completes.

## v1.8.0

IP Ban Manager 1.8.0 adds automation events, service parity for blocked networks and GeoIP updates, logbook entries for successful state changes, a version label beside the live panel title, full integration translations in 26 languages, entry metadata for backup/export, IPv6 wildcard shorthand, and fixes notification **Open settings** links to open the live panel.

### Added

- Home Assistant events for exact IP bans and unbans, login-threshold reached (before auto-ban), allowlisted-login escalation, and allowlist/blocked-network add/remove.
- `ip_ban_manager.add_blocked_network`, `ip_ban_manager.remove_blocked_network`, and `ip_ban_manager.update_geoip` services.
- Logbook entries for successful ban, allowlist, blocked-network, and GeoIP database changes.
- Installed integration version shown beside the **IP Ban Manager** panel title.
- IPv6 wildcard shorthand for allowlisted and blocked networks, such as `2001:db8:1:2:*` (expands to `/64`) and `2001:db8::*` (expands to `/32`), matching the existing IPv4 `192.168.1.*` flow.
- Entry metadata (`added_at`, `source`) on allowlist and blocked-network rows for backup import/export and internal tracking.
- Date/time and source labels on **Blocked network** and **Blocked IP** rows in the live panel, including legacy **Added before tracking** rows where metadata is missing.
- Panel dates and times follow the signed-in Home Assistant user's locale, timezone, and 12/24-hour preference (with safe fallbacks for non-IANA timezone sentinels such as `local`).
- Full integration i18n for config flow, options, services, exceptions, repairs, selectors, entity names, and the live panel in **26 languages** (English plus 25 translated locales: Catalan, Czech, Danish, Dutch, Finnish, French, German, Greek, Hungarian, Italian, Japanese, Korean, Norwegian Bokmål, Polish, Portuguese, Brazilian Portuguese, Romanian, Russian, Slovak, Spanish, Swedish, Turkish, Ukrainian, Simplified Chinese, and Traditional Chinese). Unsupported Home Assistant languages fall back to English.

### Changed

- Config-flow and options selectors now use Home Assistant `translation_key` labels instead of hardcoded English option text.
- Repair health summaries use localized issue templates, including structured `ip_bans.yaml` access messages.
- **Allowed IP** rows in the live panel show the address only; metadata is still stored for backup/export.

### Fixed

- Ban and failed-login persistent notifications now link to `/ip_ban_manager` (the live panel) rather than the integration config-entry URL under Settings.
- When notifications are rewritten, old **Open settings** and **Open integrations** link lines are removed before the current panel link is added.
- The live panel no longer stays on **Loading…** when Home Assistant passes a non-IANA timezone (for example `local`) to date formatting, or when a render error would previously abort the UI silently.

## v1.7.1

IP Ban Manager 1.7.1 hardens config-entry unload and reload so the panel API and runtime hooks detach cleanly when the entry is unloaded, then rebind on setup/reload. No new user-facing features. A Home Assistant Core restart is still required after updating the integration's Python files.

### Fixed

- Unloading the config entry clears the live HTTP handler table, so sticky Home Assistant routes for status, manage, and silence return **not loaded** instead of running integration logic while the entry is down.
- Reloading the config entry rebinds those handlers and restores patches, services, and panel API state for the already-loaded module.
- Unload also clears internal bypass-network state left in the HTTP app.

### Changed

- README clarifies that **Reload** restores runtime state for the loaded module, while a **Core restart** is still required for newly installed or updated Python code.

## v1.7.0

IP Ban Manager 1.7.0 expands backup/restore with browser download and upload, keeps on-disk Save/Restore for `/config`, and tightens the Options layout in the live panel.

### Added

- Added **Download** and **Upload** in the live panel so a YAML backup can be saved to this device or restored from a local file without copying through `/config`.
- Upload validates the same backup format as on-disk restore and applies settings plus exact IP bans only when validation succeeds.

### Changed

- On-disk backup controls are labeled **Save** and **Restore**, still using `/config/ip_ban_manager/ip-ban-manager-backup.yaml`.
- Options moves the login attempts threshold under the top checkboxes, keeps Advanced under that control, and places Apply before GeoIP and backup.
- Bumped the bundled panel asset to `panel-v27.js` so Home Assistant loads the updated backup and Options layout.

## v1.6.2

IP Ban Manager 1.6.2 is a hardening patch. It keeps Configure from wiping silenced allowlisted-login addresses, makes the silence API POST-only with administrator auth, and adds a few packaging and upgrade-safety checks. No new user-facing features.

### Fixed

- Saving **Configure** no longer drops silenced allowlisted-login addresses that are managed outside that form.
- The allowlisted-login silence API now requires an administrator session and rejects GET requests, so it cannot be triggered by a cross-site image or link. Panel **Don't show for this address again** links are unchanged.
- The `add_allowlist_network` service now uses the same local-path lockout safety checks as the live panel.
- Removing an Allowed IP from the live panel asks for confirmation when default-deny or blocked networks are active.

### Changed

- Large diagnostic sensor list attributes stay visible on the entity, but are excluded from Recorder history.
- The HACS release zip validator now requires `panel.js` and the new helper modules.
- CI includes a canary that fails if Home Assistant removes ban hooks this integration patches.

## v1.6.1

IP Ban Manager 1.6.1 is a hardening patch. It closes a notification-token security gap, stops duplicate live-panel API routes after integration reload, and brings panel allowlist-add in line with the lockout safety checks that already existed elsewhere. No new user-facing features.

### Fixed

- Closed a gap where a notification action token could globally disable all allowlisted-login notifications without an administrator session. Per-address **Don't show for this address again** behavior is unchanged.
- Reloading the integration no longer registers duplicate status, manage, or silence HTTP endpoints. Setup now skips paths that are already registered for the Home Assistant process.
- Adding an allowlist entry from the live panel now runs the same lockout safety checks already used when removing allowlist entries or editing blocked networks, and still rejects networks that would cover an exact banned IP.
- Panel boolean settings now use Home Assistant's boolean parsing instead of raw Python `bool()`, so string values like `"false"` are not treated as enabled.

## v1.6.0

IP Ban Manager 1.6.0 adds manual backup/restore for managed settings and exact bans, and fixes default-deny access when a local Home Assistant hostname resolves to IPv6 link-local instead of IPv4.

### Added

- Added **Export** and **Import** buttons to the live panel. Export writes `/config/ip_ban_manager/ip-ban-manager-backup.yaml`; Import validates and restores that same file manually.
- Added `ip_ban_manager.export_config` and `ip_ban_manager.import_config` services for automations/scripts that want the same manual backup/restore behavior.
- Backup files include IP Ban Manager's managed settings plus a timestamp-preserving copy of Home Assistant's exact IP bans.

### Fixed

- Treats enabled-adapter IPv6 link-local networks as local access paths, so the safe local-network default can include them.
- Keeps enabled-adapter IPv6 link-local access out of managed blocks/default-deny at runtime, matching the behavior users expect when `homeassistant.local` resolves to IPv6 on the same LAN.

## v1.5.6

IP Ban Manager 1.5.6 cleans up the bad nested folder layout left behind by the broken `v1.5.2` package.

### Fixed

- Deletes the invalid `custom_components/ip_ban_manager/custom_components/` folder if a previous bad package left it behind.
- Keeps the legacy `.cleanup` path only for old legacy folders that may contain user-modified files.

## v1.5.5

IP Ban Manager 1.5.5 widens the hidden Home Assistant internal bypass used by managed network blocks and default-deny mode.

### Fixed

- Default-deny mode now bypasses the full Home Assistant Supervisor Docker parent network (`172.30.0.0/16`) instead of only the narrower Supervisor readiness subnet.
- This keeps add-ons and other Home Assistant OS internal callers out of IP Ban Manager's managed block/default-deny path without adding those internal addresses to the visible allowlist.

## v1.5.4

IP Ban Manager 1.5.4 corrects the default-deny safety path so valid local allowlists are not rejected just because Home Assistant reports another adapter path.

### Fixed

- Protected Home Assistant's own exact interface addresses and Supervisor/internal paths from managed blocked networks and default-deny checks without adding those addresses to the visible allowlist.
- Relaxed default-deny validation so it requires a real local access path, not every detected Home Assistant-facing subnet.
- Kept explicit blocked-network validation strict when a managed block overlaps a detected local access path without an allowed route back in.
- Reworded setup, Configure, and panel/API safety errors so they describe the actual local access-path risk instead of blaming a vague detected Home Assistant network.

### Validation

- Added regression coverage for default-deny setups with one valid visible local path, empty detected-subnet results, explicit local block rejection, and Home Assistant self-address bypass.
- Bumped the manifest version to `1.5.4` for HACS update detection.

## v1.5.3

IP Ban Manager 1.5.3 is a clean packaging recovery release for HACS installs after the first `v1.5.2` zip was generated with the wrong folder layout.

### Fixed

- Fixed the HACS release zip layout so `manifest.json` and the integration files are at the zip root, where HACS expects them for `zip_release` installs.
- Added release-zip validation to the GitHub release workflow so future packages fail before upload if they contain `custom_components/` nesting, miss required root files, or include Python cache files.
- Bumped the manifest version to `1.5.3` so HACS users get a clean update path instead of wondering whether they have the corrected `v1.5.2` asset.

## v1.5.2

IP Ban Manager 1.5.2 is a packaging-only release that switches HACS updates to a dedicated release zip so GitHub can count future HACS downloads correctly.

### Fixed

- Added HACS `zip_release` metadata for `ip-ban-manager.zip`.
- Added an automated release asset workflow so future GitHub releases attach the HACS zip consistently.

## v1.5.1

IP Ban Manager 1.5.1 is a focused fix release for numeric diagnostics, Supervisor update compatibility, and the default-deny panel option.

### Fixed

- Diagnostic count sensors now advertise `state_class: measurement` and an empty unit so Home Assistant treats them as numeric and can graph them.
- Default-deny safety checks now ignore Home Assistant Supervisor's internal Docker network while still preserving Supervisor readiness checks during Core updates.
- The live panel now surfaces backend validation text instead of a raw `Response error: 400` when a safety check rejects a change.

## v1.5.0

IP Ban Manager 1.5.0 adds optional local GeoIP location labels for public IP addresses and tightens the allowlisted-login notification action.

### Added

- Added a **GeoIP location labels** option to the live panel and Configure flow.
- When enabled, IP Ban Manager downloads DB-IP City Lite to `/config/ip_ban_manager/geoip/dbip-city-lite.mmdb` and reads it locally.
- Blocked-IP rows and IP Ban Manager notifications can show approximate city/country labels for public IPs, with a quiet DB-IP attribution footer in notifications and a linked DB-IP City Lite credit in the panel.
- Added a lightweight panel health check for IP-ban setup, panel registration, legacy cleanup, GeoIP readiness, and ban-file access.
- Added small rolling snapshots before IP Ban Manager rewrites `ip_bans.yaml`.
- Added internal panel/API metrics so diagnostics can show write activity, API errors, snapshots, GeoIP lookups, and reverse-DNS cache use.

### Fixed

- Hardened **Don't show for this address again** so it dismisses matching allowlisted-login notifications even when the visible message has been rebranded, rewritten, or only carries the address inside the action URL.
- Silenced allowlisted addresses now stay quiet even after repeated failed-login escalation would normally create a stronger notification.
- New **Don't show for this address again** links now open the admin-only IP Ban Manager panel and use the admin-protected manage API; the token endpoint remains only as a compatibility fallback for older notifications.
- The bundled panel is registered with Home Assistant's `require_admin` flag, so non-admin users cannot open the IP Ban Manager panel.
- Bumped the bundled panel web component and static asset URL to `panel-v18.js` so Home Assistant loads the current GeoIP panel wording, credit area, quiet background refreshes, and admin-only notification action.
- Moved legacy-folder cleanup and GeoIP reader warmup off the startup-critical setup path while keeping the ban hooks and safety checks applied immediately.
- Panel API responses now return a consistent success/error shape so the UI can show clean messages without falling back to raw object errors.
- Reverse-DNS names are cached briefly for allowlisted-login notifications so repeated failures do not keep hitting the resolver.
- Health checks now read panel registration from Home Assistant's real panel state and stay quiet when everything is healthy.
- Snapshot metrics are updated on the Home Assistant event loop, not from the file-writing executor thread.
- Repeated panel option saves now skip unchanged config-entry writes and apply follow-up live settings from the updated entry state.
- Allowlisted-login silence actions now use the same guarded option writer, so repeated clicks can dismiss matching notifications without rewriting unchanged options.

### Privacy

- No online IP lookup is made while handling logins, bans, notifications, or panel status.
- Private, loopback, and local-network addresses are skipped.

### Validation

- Added regression coverage for GeoIP panel status, enabling the option, notification location text, and encoded allowlisted-login notification action dismissal.
- Added regression coverage for panel health, structured panel API errors, live API payloads, and ban-file snapshots.
- Added regression coverage for unchanged panel option saves so they do not churn config storage.
- Added regression coverage for repeated per-address silence actions dismissing notices without extra config writes.
- Bumped the manifest version to `1.5.0` for HACS update detection.

## v1.4.8

IP Ban Manager 1.4.8 makes the already-published IPv4/IPv6 UI wording reliably visible after HACS updates.

### Fixed

- Bumped the bundled panel web component and static asset URL from `panel-v9.js` to `panel-v10.js`, forcing Home Assistant and browsers to load the current panel instead of a stale cached copy.
- Updated the Configure dialog helper text so **Allowed IPs**, **Blocked IPs**, and **Blocked networks** all explicitly describe IPv4/IPv6 support.

### Validation

- Verified the panel asset served from Home Assistant includes the IPv4/IPv6 wording and `ip-ban-manager-panel-v10` after installation.
- Bumped the manifest version to `1.4.8` for HACS update detection.

## v1.4.7

IP Ban Manager 1.4.7 tightens the legacy upgrade path so old installs finish migrating without leaving a dead `ban_allowlist` card behind.

### Fixed

- When the UI setup flow absorbs an old `ban_allowlist` config entry, IP Ban Manager now records that exact legacy entry and removes it automatically after the new `ip_ban_manager` entry starts.
- The one-time migration marker is scrubbed from the new config entry immediately after setup, so the stored entry stays clean after migration.
- Existing fallback cleanup for leftover legacy entries and stale `custom_components/ban_allowlist` folders remains in place.

### Validation

- Added regression coverage for config-flow legacy absorption, exact old-entry removal, and migration-marker cleanup.
- Bumped the manifest version to `1.4.7` for HACS update detection.

## v1.4.6

IP Ban Manager 1.4.6 tightens the notification action path and completes the IPv4/IPv6 polish pass before the next public release.

### Fixed

- The **Don't show for this address again** notification action now preserves the saved silenced-address order instead of rebuilding it from an unordered set.
- Per-address allowlisted-login notification silencing now dismisses only matching notifications for that IP address.
- Rewritten allowlisted-login notifications now detect IPv6 addresses when adding the per-address silence action.
- Exact blocked-IP validation text now correctly says exact IPv4 or IPv6 addresses only; CIDR ranges and wildcards belong in **Blocked networks**.

### Improved

- First-run local-network detection now considers useful IPv4 and IPv6 subnets from Home Assistant's enabled/default adapters.
- Loopback, link-local, multicast, and unspecified detected networks are still ignored so the automatic safe default stays conservative.
- README and service descriptions now spell out IPv4/IPv6 support clearly, while keeping IPv4 wildcard shorthand documented as IPv4-only.

### Validation

- Added regression coverage for dual-stack local subnet detection and first-run setup imports.
- Added regression coverage for IPv6 Allowed IPs, exact Blocked IPs, Blocked Networks, services, and allowlisted-login notification actions.
- Bumped the manifest version to `1.4.6` for HACS update detection.

## v1.4.5

IP Ban Manager 1.4.5 locks down the live management API used by the bundled panel and notification actions.

### Security

- The live status endpoint now explicitly requires a Home Assistant administrator.
- The allowlisted-login notification silence endpoint now explicitly requires a Home Assistant administrator before changing integration options.

### Validation

- Added regression coverage for admin-only access on the status and notification-silence endpoints.
- Bumped the manifest version to `1.4.5` for HACS update detection.

## v1.4.4

IP Ban Manager 1.4.4 tightens the safety rails around default-deny mode, service calls, and direct panel/API option writes.

### Safety

- Prevented the `remove_allowlist_network` service from removing the only local allowlist path when default-deny mode or managed network blocks would leave Home Assistant unreachable.
- Default-deny mode now refuses to enable unless Home Assistant can detect a local subnet and verify that the subnet stays allowed.
- Login-attempt thresholds are now clamped in backend code from every entry point, so setup, Configure, and the live panel/API all enforce the same `0` to `100` range.

### Improved

- Cleaned up internal emergency-disable naming so the code reflects both supported recovery paths: `ip_ban_manager: disabled` and `/config/ip_ban_manager.disabled`.

### Validation

- Added regression coverage for service-level allowlist lockout prevention, default-deny without a detected local subnet, and backend threshold clamping.
- Bumped the manifest version to `1.4.4` for HACS update detection.

## v1.4.3

IP Ban Manager 1.4.3 adds a second emergency recovery path for users who can reach Home Assistant files over SMB, Studio Code Server, terminal, or another local file-access method.

### Added

- Added `/config/ip_ban_manager.disabled` as an emergency disable file. If the file exists when Home Assistant starts, IP Ban Manager stands down without installing runtime hooks, panel, services, sensors, managed blocked networks, or default-deny handling.
- Kept `ip_ban_manager: disabled` as the YAML emergency option. Either recovery path works by itself; if both are present, IP Ban Manager still stands down.

### Improved

- Updated the Repair message to tell users how to re-enable IP Ban Manager from either emergency path.
- Updated the README emergency section to prefer the file-based escape hatch for SMB-friendly recovery, while still documenting the YAML option.

### Validation

- Added regression coverage for the emergency disable file by itself and together with the YAML disable option.
- Bumped the manifest version to `1.4.3` for HACS update detection.

## v1.4.2

IP Ban Manager 1.4.2 cleans up the emergency recovery YAML so the documented escape hatch is simple and obvious.

### Fixed

- Replaced the awkward emergency-disable example with the cleaner supported form:

  ```yaml
  ip_ban_manager: disabled
  ```

- Updated the Home Assistant Repair text to show the same clean recovery key.
- Clarified in the README that the emergency switch only disables IP Ban Manager. It does not uninstall the integration or remove Home Assistant's native exact bans from `ip_bans.yaml`.

### Compatibility

- Kept the earlier `disable_ban_manager: true` emergency key accepted quietly, so anyone who already copied the old snippet is not stranded during recovery.

### Validation

- Added regression coverage for the clean emergency-disable YAML form and the legacy compatibility key.
- Bumped the manifest version to `1.4.2` for HACS update detection.

## v1.4.1

IP Ban Manager 1.4.1 tightens the new default-deny and sidebar behavior, and adds a local-file emergency disable option for recovery.

### Added

- Added a YAML emergency kill switch: `ip_ban_manager: disable_ban_manager: true`. When enabled, IP Ban Manager skips its runtime hooks, panel, services, sensors, managed blocked networks, and default-deny handling, then creates a Repair warning so the disabled state is visible after Home Assistant starts.

### Fixed

- Fixed default-deny allowlist matching for IPv4-mapped IPv6 addresses, so hostname access paths like `::ffff:192.168.1.x` still match IPv4 Allowed IPs such as `192.168.1.0/24`.
- Fixed **Show in sidebar** so it hides only the left-menu entry. The IP Ban Manager panel remains registered for **Settings > Devices & services > IP Ban Manager > Configure**.

### Validation

- Added regression coverage for the emergency YAML disable path, IPv4-mapped IPv6 allowlist matching, and sidebar-hidden Configure access.

## v1.4.0

IP Ban Manager 1.4.0 adds a guarded default-deny mode for users who want to allow only trusted addresses and networks, while separating lockout-sensitive controls from everyday options.

### Added

- Added **Block everything outside Allowed IPs** to setup and Configure.
- Default-deny mode blocks any source address that is not covered by Allowed IPs, while exact IP bans and specific Blocked networks continue to work normally.
- The Blocked Networks diagnostic sensor now reports whether default-deny mode is enabled.
- Split potentially disruptive controls into an **Advanced** group in setup, Configure, and the live panel so risky choices stand apart from normal notification/sidebar options.

### Safety

- Default-deny mode refuses to save when it would block a detected local Home Assistant subnet without a matching Allowed IPs entry.
- `127.0.0.1` remains available as a setup safe default, and the detected local subnet checkbox is selected by default on first setup.
- The live panel marks risky controls with short **Be careful** descriptions instead of mixing them in with routine settings.

### Validation

- Added regression coverage for setup and Configure default-deny safety, live lookup behavior, allowlist precedence, and diagnostic attributes.
- Bumped the manifest version to `1.4.0` for HACS update detection.

## v1.3.5

IP Ban Manager 1.3.5 makes allowlisted failed-login notifications less noisy without hiding real trouble.

### Added

- Allowlisted failed-login notifications now include a **Don't show for this address again** link for the specific source IP.
- Silenced allowlisted addresses are saved in the integration options, so the choice survives restarts and future Configure saves.

### Safety

- Per-address silencing only suppresses low-priority allowlisted login notices. IP Ban Manager still escalates if that trusted address repeatedly fails authentication.

### Validation

- Added regression coverage for per-address notification silencing, preserving notifications for other allowlisted addresses, and repeated-failure escalation.
- Bumped the manifest version to `1.3.5` for HACS update detection.

## v1.3.4

IP Ban Manager 1.3.4 tightens the runtime ordering around Home Assistant's native IP ban manager.

### Fixed

- Managed blocked networks now keep working after Home Assistant reloads `ip_bans.yaml`. Home Assistant replaces its internal exact-ban lookup during that load, so IP Ban Manager now reapplies its network-aware lookup immediately afterward.
- Network-only block lists now stay active even when there are no exact IP bans in `ip_bans.yaml`.

### Improved

- Integration setup no longer rewrites or deletes `ip_bans.yaml` just because IP Ban Manager loaded. Exact ban file writes now happen only when the user changes exact bans through the UI or services.
- Added unload cleanup for the new ban-load hook so integration reloads restore Home Assistant internals cleanly.

### Validation

- Added regression coverage for network-only blocking, Home Assistant ban-file reload ordering, and hook restoration on unload.
- Bumped the manifest version to `1.3.4` for HACS update detection.

## v1.3.3

IP Ban Manager 1.3.3 adds Home Assistant Repairs for migration cleanup issues that need user attention.

### Added

- Added a Repair when old `ban_allowlist:` YAML is still present after IP Ban Manager has already imported it into the UI config entry.
- Added a Repair when a stale legacy folder cannot be moved out of Home Assistant's loader path, including the affected path list.

### Improved

- Legacy cleanup files now stay contained under `custom_components/ip_ban_manager/.cleanup`.
- Old top-level `ip_ban_manager_legacy_backup` folders are moved into the integration cleanup folder when possible.
- Cleanup destinations are collision-safe, so repeated cleanup runs do not overwrite earlier saved folders.
- Added regression coverage for legacy YAML Repairs, cleanup-failure Repairs, cleanup Repair clearing, and cleanup destination collisions.
- Bumped the manifest version to `1.3.3` for HACS update detection.

## v1.3.2

IP Ban Manager 1.3.2 tightens the local-network lockout safety check for managed blocked networks.

### Fixed

- Blocking a detected local Home Assistant network now requires an allowed entry that covers that detected local network, not just one allowlisted host inside it.
- Mixed IPv4/IPv6 allowlists and blocked-network entries are handled cleanly during the local-network safety check.
- Added regression coverage for the single-host allowlist case so the UI cannot accept a local subnet block that could still lock users out.

## v1.3.1

IP Ban Manager 1.3.1 improves legacy cleanup for systems that previously installed the old `ban_allowlist` folder.

### Fixed

- Opening the new **IP Ban Manager** config flow now absorbs an existing legacy `ban_allowlist` config entry instead of leaving users stuck on the old domain.
- Once the new integration is running, a verified stale `custom_components/ban_allowlist` folder is moved out of Home Assistant's loader path so future restarts do not keep loading the old integration.
- Added regression coverage for both the legacy config-entry absorption path and stale-folder cleanup path.

## v1.3.0

IP Ban Manager 1.3.0 focuses on safer defaults and cleaner protection around real lockout risks.

### Added

- Default the detected local network checkbox on during first setup, so new users are less likely to lock themselves out when using local-only or block-heavy configurations.
- Reject managed blocked-network settings that would cover a detected local Home Assistant network without a matching allowed local entry.

### Improved

- Capture more Home Assistant failed-login notification paths so IP Ban Manager can normalize the messages earlier and more consistently.
- Narrow the clear-ban confirmation so it only appears when clearing multiple exact bans at once. Clearing the only remaining ban now saves directly.
- Keep routine allowlist edits frictionless while still blocking settings that could realistically cut off local access.

## v1.2.15

IP Ban Manager 1.2.15 fixes HACS installation by shipping only the real `ip_ban_manager` integration folder.

### Fixed

- Removed the standalone legacy `custom_components/ban_allowlist` compatibility folder from the release package. HACS only supports one integration folder per repository and was installing `ban_allowlist` instead of `ip_ban_manager` for some users.
- Kept legacy `ban_allowlist:` YAML absorption and stale old-domain config-entry cleanup inside the main `ip_ban_manager` integration.
- Added regression coverage so the repository cannot accidentally ship more than one HACS-managed integration folder again.
- Bumped the manifest to `1.2.15` for HACS update detection.

## v1.2.14

IP Ban Manager 1.2.14 fixes blank banned-IP submissions and adds a safety confirmation before clearing every exact ban.

### Fixed

- Fixed the **Banned entries** field so it can be submitted empty, matching the UI text that says leaving it empty clears exact bans.
- Added a dedicated confirmation step before an empty **Banned entries** submit can remove every current exact IP ban from Home Assistant.
- Added regression coverage for the optional banned-IP field, the clear-all confirmation flow, and branded exact-ban notifications from the allowlisted auto-ban path.
- Bumped both manifests to `1.2.14` for HACS update detection.

## v1.2.13

IP Ban Manager 1.2.13 adds an opt-in backend mode for broad allowlists where individual bad-login sources should still become exact Home Assistant bans.

### Added

- Added **Allow automatic bans inside Allowed IPs** to setup and Configure. When enabled, an allowed subnet can still bypass managed blocked networks, but a specific IP inside that subnet can become an exact Home Assistant ban after failed logins.

### Kept

- The default behavior is unchanged: allowed IPs and networks remain fully trusted and do not become automatic bans unless this new option is enabled.
- Bumped both manifests to `1.2.13` for HACS update detection.

## v1.2.12

IP Ban Manager 1.2.12 tightens the legacy `ban_allowlist` migration cleanup so old cards are removed safely without extra retry churn.

### Fixed

- Removed stale old-domain `ban_allowlist` config entries from the full runtime config-entry list once **IP Ban Manager** exists.
- Added a startup cleanup pass using Home Assistant's started helper, which runs at startup or immediately if Home Assistant is already running.
- Added a safety guard so legacy entries are not removed unless a real `ip_ban_manager` config entry exists, preserving first-time imports.
- Removed the unnecessary delayed retry sweep from the cleanup path.
- Added regression coverage for full-entry cleanup, started-state cleanup, and the no-target safety guard.
- Bumped both manifests to `1.2.12` for HACS update detection.

## v1.2.11

IP Ban Manager 1.2.11 removes stale old-domain entries from the new config-entry setup path.

### Fixed

- Removed leftover `ban_allowlist` config entries when the active **IP Ban Manager** config entry starts.
- Kept first-time old-domain imports safe by letting either migration path remove the old entry without racing or hanging setup.
- Added regression coverage for config-entry startup cleanup.
- Bumped both manifests to `1.2.11` for HACS update detection.

## v1.2.10

IP Ban Manager 1.2.10 removes stale old-domain config entries when a new `ip_ban_manager` entry already exists.

### Fixed

- Added startup cleanup for leftover `ban_allowlist` config entries after the new **IP Ban Manager** entry exists.
- Kept first-time old-domain migration safe by allowing the legacy loader to import old data before the old entry is removed.
- Added regression coverage for stale old-domain entry cleanup.
- Bumped both manifests to `1.2.10` for HACS update detection.

## v1.2.9

IP Ban Manager 1.2.9 is the clean CI release for the legacy migration loader.

### Fixed

- Applied the same Black/isort formatting that GitHub Actions requires for the new legacy migration tests and loader.
- Removed an unused import from the legacy `ban_allowlist` compatibility loader.
- Bumped both manifests to `1.2.9` for HACS update detection.

## v1.2.8

IP Ban Manager 1.2.8 restores the old-domain compatibility loader so existing `ban_allowlist` entries can migrate instead of staying stuck as **Not loaded**.

### Fixed

- Added a tiny legacy `ban_allowlist` loader that imports old stored entries into **IP Ban Manager** and removes the stale old entry.
- Kept new installs and normal setup on the `ip_ban_manager` domain while preserving an upgrade path for users who still have a stored `ban_allowlist` config entry.
- Added regression tests for old-domain entry import and cleanup.
- Bumped the manifest version to `1.2.8` for HACS update detection.

## v1.2.7

IP Ban Manager 1.2.7 completes the visible migration from the old integration name.

### Fixed

- Existing config entries titled `ban_allowlist` or **IP Ban Allowlist** are now renamed to **IP Ban Manager** during setup.
- Added regression coverage so old entry titles cannot keep showing on the Home Assistant Integrations page after the domain migration.
- Bumped the manifest version to `1.2.7` for HACS update detection.

## v1.2.6

IP Ban Manager 1.2.6 unifies the allowlisted-login wording with Home Assistant's notification terminology.

### Changed

- Renamed the **Allowlisted login notices** setup and Configure label to **Allowlisted login notifications**.
- Updated matching README, changelog, notification-action, and test wording so the integration consistently uses "notifications" instead of "notices".
- Bumped the manifest version to `1.2.6` for HACS update detection.

## v1.2.5

IP Ban Manager 1.2.5 is a polish release for the public setup and documentation flow.

### Fixed

- Fixed the first-run setup label for **Allowlisted login notifications** so Home Assistant no longer shows the internal option key.
- Refreshed the README example screenshots from a live Home Assistant install with the current setup, allowlist, and ban-management UI.
- Bumped the manifest version to `1.2.5` for HACS update detection.

## v1.2.4

IP Ban Manager 1.2.4 adds a quieter path for trusted sources that fail authentication without being banned.

### Added

- Added **Allowlisted login notifications** as a setup and Configure option so allowlisted failed-login notifications can be silenced without disabling real ban notifications.
- Added an **Allowlisted login notifications** link directly on allowlisted failed-login notifications. Selecting it silences those low-priority notifications and dismisses the current notification.

### Changed

- Allowlisted failed-login notifications no longer include the settings link, because no IP was blocked and there is usually nothing urgent to manage.
- Silenced allowlisted failed-login notifications still escalate after repeated failures, so a trusted source that keeps failing authentication is still surfaced.
- Bumped the manifest version to `1.2.4` for HACS update detection.

## v1.2.3

IP Ban Manager 1.2.3 fixes one last notification polish issue found after the 1.2.2 release.

### Fixed

- Existing Home Assistant HTTP login/ban notifications are now normalized into the current IP Ban Manager branded format as soon as the integration starts, instead of waiting for the next failed-login event.
- Bumped the manifest version to `1.2.3` for HACS update detection.

## v1.2.2

IP Ban Manager 1.2.2 polishes the Home Assistant repair and persistent notification experience for the public release.

### Fixed

- Switched branded persistent notifications to an embedded icon so the logo does not depend on Home Assistant external/internal URL routing or the old/new integration domain during migration.
- Cleaned the HTTP IP banning repair message so it only shows the required `http.ip_ban_enabled: true` setting. The login-attempt threshold remains managed by IP Ban Manager setup and Configure.
- Kept repair-style notification previews visually consistent with the normal IP Ban Manager login/ban notifications by using a blank Home Assistant notification title and the branded body header.
- Removed a duplicate notification-dismiss call from automatic notification cleanup.
- Bumped the manifest version to `1.2.2` for HACS update detection.

## v1.2.1

IP Ban Manager 1.2.1 fixes the HACS packaging layout so new installs load the real `ip_ban_manager` integration instead of the old migration shim.

### Fixed

- Fixed the packaging path so HACS installs the real `ip_ban_manager` integration cleanly.
- Added direct absorption of leftover `ban_allowlist:` YAML inside the `ip_ban_manager` integration.
- Changed YAML imports to be one-time only: once a UI config entry exists, leftover YAML is ignored instead of overwriting UI-managed settings on restart.
- Bumped the manifest version to `1.2.1` so HACS users get a clean update prompt.

### Upgrade note

- If Home Assistant says "This integration cannot be added from the UI", update to `v1.2.1`, restart Home Assistant, then add **IP Ban Manager** from the UI again. Existing Home Assistant `http:` IP-ban settings can stay in `configuration.yaml`.
- Leftover `ban_allowlist:` YAML is absorbed automatically when IP Ban Manager first loads. After it imports, remove that YAML key and restart; if it is left behind, IP Ban Manager silently ignores it once a UI entry already exists.

## v1.2.0

IP Ban Manager 1.2.0 is the public-ready release for the expanded integration: live exact-IP bans, allowlists, managed network blocks, automatic-ban controls, branded notifications, and the completed `ip_ban_manager` domain migration.

### Highlights

- Manage Home Assistant exact IP bans from the UI without restarting Home Assistant.
- Add managed **Blocked networks** for CIDR ranges and IPv4 wildcard shorthand, such as `192.168.1.0/24` or `192.168.1.*`.
- Keep allowlisted IPs and networks trusted even when they fall inside a managed blocked network.
- Enable or disable automatic bans, automatic-ban notifications, and the login-attempt threshold from setup and Configure.
- Show branded IP Ban Manager login/ban notifications with a compact local icon header and a direct settings link.
- Keep diagnostics for exact bans, allowlisted networks, managed blocked networks, and failed-login sources.

### Changed

- Migrated the integration domain, config URL, entity platform, and service namespace to `ip_ban_manager`.
- Updated HACS-facing metadata, README examples, YAML examples, service names, tests, integration-test fixtures, and development targets for the new domain.
- Refined the README header so the product name is simply **IP Ban Manager** with the icon beside it.

### Improved

- Added a local static icon route for persistent notifications so the icon does not depend on external README or brand asset URLs.
- Removed leftover migration cleanup code from the new integration path; old-domain handling now lives only in the compatibility loader.
- Lowered the documented and HACS minimum Home Assistant version to `2024.7.4` after testing the integration there.

### Compatibility

- Existing config entries are migrated to `ip_ban_manager` automatically on restart.
- Existing YAML is imported into the new domain by the compatibility loader, but new documentation uses `ip_ban_manager:`.
- Services now live under `ip_ban_manager.*`; update automations or scripts that call the older service namespace.

## v1.1.2

### Fixed

- Replaced the dynamic GitHub license badge with a static AGPL-3.0-only Shields badge so HACS does not render a broken license image in cached README views.

### Note

- HACS update/download dialogs may still show the generic "icon not available" placeholder for custom integrations because HACS currently reads those icons from the public brands CDN instead of Home Assistant's local custom-integration brand API. IP Ban Manager ships the correct local brand assets under `custom_components/ip_ban_manager/brand/` and repository-level `brand/`.

## v1.1.1

### Fixed

- Added the repository-level `brand/icon.png` and `brand/logo.png` assets expected by HACS for integration cards and update dialogs.
- Bumped the manifest version so HACS installations can refresh cleanly from the public release instead of staying on cached 1.0.0/1.1.0 metadata.

## v1.1.0

IP Ban Manager 1.1.0 expands the ban-management UI beyond exact IP entries while keeping Home Assistant's native ban manager in charge of exact bans.

### Added

- Separate **Blocked networks** field for CIDR networks and IPv4 wildcard shorthand, such as `192.168.1.*`.
- Allowlist precedence over managed blocked networks, so trusted addresses can stay allowed inside a blocked subnet.
- Optional suppression of Home Assistant's automatic ban/login persistent notifications.
- Diagnostic sensor coverage for managed blocked networks.

### Improved

- First-run setup stores the automatic-ban notification preference correctly.
- First-run setup uses a clean **Automatic ban notifications** checkbox heading instead of exposing the internal option key.
- The options form can submit successfully with an empty **Blocked networks** field.
- Documentation now distinguishes exact Home Assistant bans from IP Ban Manager's managed blocked networks.

## v1.0.0

IP Ban Manager 1.0.0 is the first public release of the expanded integration. It keeps Home Assistant's native IP ban file and ban manager in charge, then adds the UI and safety rails that were missing: setup from the UI, live allowlist edits, live ban review/removal, automatic-ban controls, diagnostics, and scriptable services.

This is still intentionally marked as a **HACK** because Home Assistant does not expose a supported public API for every part of this workflow. The implementation keeps that internal touch point small, tested, and reversible on unload.

### Highlights

- Config flow setup with automatic YAML import.
- Polished UI setup shows automatic-ban controls and allowlist safe-default checkboxes for `127.0.0.1` and Home Assistant's detected local subnet.
- Live **Allowed IPs** and **Banned IPs** management from the integration options, with safe defaults, inline guidance, and readable ban timestamps.
- IPv4 wildcard shorthand for allowlisted networks, such as `192.168.1.*`.
- Immediate ban and allowlist updates without restarting Home Assistant.
- Banned IP timestamp display as readable local times, with timestamps preserved when existing bans remain.
- Atomic writes to Home Assistant's native `ip_bans.yaml` file.
- Oldest-first `ip_bans.yaml` rewrites so new bans appear at the bottom.
- Safety warnings that reject all-Internet allowlist entries, banning allowlisted IPs, typo removals, allowlist networks containing active bans, and unconfirmed clear-all ban service calls before anything is written.
- Consistent live hook installation even when the integration starts with an empty allowlist, plus clean hook restoration when the integration is unloaded.
- Services for adding, removing, and clearing IP bans and allowlist entries.
- Diagnostic sensors for active bans, allowlisted networks, and failed-login sources.
- Cleanup of stale Home Assistant ban/login persistent notifications when the matching IP is unbanned.
- Integration icon, README screenshots, and updated HACS/repository metadata.

### Notes

- Visible integration name is now **IP Ban Manager**.
- Documentation now clearly warns that this integration is a **HACK** because it wraps internal Home Assistant HTTP ban manager behavior.
- Documentation and issue links now point to `Wheemer/ip-ban-manager`.

### Compatibility

- YAML configuration is still imported under the new integration domain.
- Service IDs now use `ip_ban_manager.*` to match the integration domain.
