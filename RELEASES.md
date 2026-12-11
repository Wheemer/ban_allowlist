# Release Summary

This page is the quick release map. Click any version for the full notes in [CHANGELOG.md](CHANGELOG.md).

| Release | Highlights |
| --- | --- |
| [v1.12.1](CHANGELOG.md#v1121) | Opt-in Ban Allowlist import with a manual cleanup reminder. |
| [v1.12.0](CHANGELOG.md#v1120) | Client certificate access for NPM and Home Assistant Link, phone enrollment, and safer allowlist changes. |
| [v1.11.7-1](CHANGELOG.md#v1117-1) | Pre-release: optional certificate-verified Home Assistant Link access with default deny enabled. |
| [v1.11.6](CHANGELOG.md#v1116) | Enables full HACS validation for default catalog submission. |
| [v1.11.5](CHANGELOG.md#v1115) | Safer access-policy changes, amber warnings when reducing protection, and more reliable settings saves and GeoIP update checks. |
| [v1.11.4](CHANGELOG.md#v1114) | Migrates live settings into Home Assistant's internal storage and adds an automation action for Public Region Lock. |
| [v1.11.3](CHANGELOG.md#v1113) | Persistent live settings across reinstalls, with a notice for restored restrictions. |
| [v1.11.2](CHANGELOG.md#v1112) | Stops NGINX Proxy Manager add-on discovery from using the deprecated Supervisor token API. |
| [v1.11.1](CHANGELOG.md#v1111) | Optional automatic DB-IP updates, notification links that open the right tab, and IPv6 localhost defaults for new and existing installs. |
| [v1.11.0](CHANGELOG.md#v1110) | Compact panel and immediate setting saves, faster loading and GeoIP, NPM outage recovery, safer startup/reload and DNS handling, and updated translations and documentation. |
| [v1.10.4-3](CHANGELOG.md#v1104-3) | Pre-release: safer region and DNS settings, NPM error recovery, reload and history fixes, and clearer panel feedback and translations. |
| [v1.10.4-2](CHANGELOG.md#v1104-2) | Pre-release: audit fixes for startup, NPM policy preservation and recovery, authorization caching, settings, GeoIP, bans, and activity history. |
| [v1.10.4-1](CHANGELOG.md#v1104-1) | Pre-release: compact panel refinements, immediate setting saves with named toasts, faster initial loading, and startup/NPM recovery fixes. |
| [v1.10.3](CHANGELOG.md#v1103) | Fixes exact bans for region/default-deny blocked IPs and phantom activity from Block clicks; updates automation tooling. |
| [v1.10.2](CHANGELOG.md#v1102) | Fixes IPv6 link-local allowance migration on upgrades while respecting custom lists, explicit blocks, and removed allowances. |
| [v1.10.1](CHANGELOG.md#v1101) | Fixes regional authorization when NGINX Proxy Manager runs on a separate machine. |
| [v1.10.0](CHANGELOG.md#v1100) | Redesigned tabbed panel, consistent controls and confirmation dialogs, configurable history retention, safer country/province replacement, and automatic panel build refresh. Requires Home Assistant 2026.4.0+. |
| [v1.9.7](CHANGELOG.md#v197) | Fixes concurrent ban writes, NPM synchronization, unload/reload handling, DNS allowlist expiry, and notification consistency; clarifies documentation and updates automation dependencies. |
| [v1.9.6](CHANGELOG.md#v196) | Adds optional blocked-request rows to Incoming Activity while keeping the default view policy-filtered and diagnostics bounded. |
| [v1.9.5](CHANGELOG.md#v195) | Clarifies DNS/DDNS hostname support throughout the Allowed IPs panel, config flow, services, README, and translations. |
| [v1.9.4](CHANGELOG.md#v194) | Adds forward-resolved DNS hostname entries to Allowed IPs for DDNS clients, with background IPv4/IPv6 refresh and consistent activity filtering. |
| [v1.9.3](CHANGELOG.md#v193) | Keeps Incoming Activity limited to policy-allowed requests and updates the pinned repository automation dependencies. |
| [v1.9.2](CHANGELOG.md#v192) | Adds an opt-in mobile notification scope for every failed login attempt and the matching automation event, respecting IP Ban Manager notification settings. |
| [v1.9.1](CHANGELOG.md#v191) | Removes policy-denied requests from Incoming Activity and adds a ready-made mobile notification blueprint for bans and login security events. |
| [v1.9.0](CHANGELOG.md#v190) | Adds lightweight NGINX Proxy Manager edge authorization, bounded low-power caching, grouped Incoming Activity views, allowlist filtering, and reliable history clearing. |
| [v1.8.9](CHANGELOG.md#v189) | Adds bounded recent and 24-hour incoming activity, Supervisor-aware NGINX Proxy Manager setup, privacy-safe activity storage, and safer async connection handling. |
| [v1.8.8](CHANGELOG.md#v188) | Hotfix: keeps panel toasts visible through sidebar re-registration, follows Home Assistant date-format localization, and refreshes tested dependency tooling. |
| [v1.8.7](CHANGELOG.md#v187) | All-domain NGINX Proxy Manager protection, transactional multi-host synchronization and exact-ban writes, admin-gated services, safer backup uploads, balanced panel columns, and fully localized outcome-aware feedback. |
| [v1.8.6](CHANGELOG.md#v186) | Optional rate-limited blocked-request diagnostics, a dedicated troubleshooting control, Public Region Lock panel polish, and safer runtime module reload ordering. |
| [v1.8.5](CHANGELOG.md#v185) | Editable Public Region Lock rules, NGINX Proxy Manager backup/restore, Custom Location conflict recovery, and proactive authentication renewal. |
| [v1.8.4.4](CHANGELOG.md#v1844) | Pre-release: NGINX Proxy Manager backup/restore, recovery controls, clearer API errors, and reduced unnecessary updates. |
| [v1.8.4.3](CHANGELOG.md#v1843) | Hotfix: prevents failed-login processing errors after module reloads and updates dependency tooling and monitoring. |
| [v1.8.4.2](CHANGELOG.md#v1842) | Hotfix: keeps required OAuth, webhook, and loaded-integration callback routes reachable through Home Assistant and NGINX Proxy Manager policies. |
| [v1.8.4.1](CHANGELOG.md#v1841) | Hotfix: prevents translated backup controls from overlapping and makes NGINX Proxy Manager disconnect cleanup more reliable. |
| [v1.8.4](CHANGELOG.md#v184) | Adds optional NGINX Proxy Manager edge enforcement, automatic rule synchronization, and regional failed-login thresholds. |
| [v1.8.3.9](CHANGELOG.md#v1839) | Hotfix: restores the explicit GeoIP database download flow and prevents Apply from starting a hidden long download. |
| [v1.8.3.8](CHANGELOG.md#v1838) | Hotfix: removes the empty unit from diagnostic count sensors to stop unit-change repair warnings on existing installs. |
| [v1.8.3.7](CHANGELOG.md#v1837) | Hotfix: keeps the panel version visible, hardens config-entry reloads, adds toast feedback, and adds Public Region Lock plus callback-route protection controls. |
| [v1.8.3.6](CHANGELOG.md#v1836) | Maintenance hotfix: repository automation, GitHub Actions pins, uv tooling, Linux test lock, and startup/status test coverage. |
| [v1.8.3.5](CHANGELOG.md#v1835) | Hotfix: startup removes exact bans that landed before allowlist protection loaded, and same-turn Home Assistant login notifications get a second rewrite pass. |
| [v1.8.3.4](CHANGELOG.md#v1834) | Hotfix: public PTR labels use external DNS-over-HTTPS, failed-login notifications keep IPs as the visible source, and GeoIP labels include compact region/country codes when available. |
| [v1.8.3.3](CHANGELOG.md#v1833) | Hotfix: rewritten Home Assistant login notifications now get GeoIP labels when available, public login notices no longer show allowlisted-only actions, and stale action links are cleaned before rebuilding the notification. |
| [v1.8.3.2](CHANGELOG.md#v1832) | Hotfix: setup and Configure can add detected local plus container/Supervisor paths directly to Allowed IPs, and existing safe-default entries gain newly detected internal paths on setup/reload. |
| [v1.8.3.1](CHANGELOG.md#v1831) | Hotfix: safer bundled translation loading, TLS 1.2+ for the GeoIP fallback download, pinned GitHub Actions, tighter workflow permissions, and repository security automation. |
| [v1.8.3](CHANGELOG.md#v183) | Internal cleanup: splits the large integration module into focused helpers for runtime keys, entry options, file handling, GeoIP, reverse DNS, metrics, YAML disable handling, internal networks, and panel assets. |
| [v1.8.2](CHANGELOG.md#v182) | Hotfix: removes Home Assistant 2026.8 startup blocking-call warnings by loading bundled panel translations and panel file metadata through executor jobs. |
| [v1.8.1](CHANGELOG.md#v181) | Hotfix: fixes blank panel after 1.8.0 upgrade by clearing stale frontend panel registrations and re-registering the versioned `panel.js?v=…` module URL. |
| [v1.8.0](CHANGELOG.md#v180) | Automation events, blocked-network and GeoIP services, logbook entries, panel version label, IPv6 wildcard shorthand, 26-language i18n, backup/export metadata, blocked-network and ban row labels in the panel, and notification **Open settings** links to the live panel. |
| [v1.7.1](CHANGELOG.md#v171) | Hardening patch: config-entry unload/reload clears and rebinds panel HTTP handlers and leftover runtime state; Core restart still required for Python updates. |
| [v1.7.0](CHANGELOG.md#v170) | Backup transfer in the browser (Download/Upload), on-disk Save/Restore kept, and a clearer Options layout for threshold/Advanced/Apply. |
| [v1.6.2](CHANGELOG.md#v162) | Hardening patch: Configure preserves silenced allowlisted-login addresses, silence API is POST-only for admins, and packaging/upgrade canaries are tighter. |
| [v1.6.1](CHANGELOG.md#v161) | Hardening patch: closes a notification-token security gap, stops duplicate panel API routes on reload, and aligns live-panel allowlist-add with existing lockout checks. |
| [v1.6.0](CHANGELOG.md#v160) | Adds manual export/import buttons and services for `/config/ip_ban_manager/ip-ban-manager-backup.yaml`, plus the IPv6 link-local default-deny fix. |
| [v1.5.6](CHANGELOG.md#v156) | Deletes the invalid nested `custom_components` folder left behind by the broken `v1.5.2` package layout. |
| [v1.5.5](CHANGELOG.md#v155) | Keeps Home Assistant OS add-ons and Supervisor Docker traffic out of managed blocks/default-deny without exposing those internal addresses in Allowed IPs. |
| [v1.5.4](CHANGELOG.md#v154) | Corrects default-deny safety validation so Home Assistant's own addresses are protected internally while valid local allowlists are not rejected for unrelated detected adapter paths. |
| [v1.5.3](CHANGELOG.md#v153) | Clean HACS packaging recovery release: ships the release zip with the integration files at the zip root and adds workflow validation so bad zip layouts cannot be uploaded silently. |
| [v1.5.0](CHANGELOG.md#v150) | Adds optional local GeoIP location labels for public IPs using a downloaded DB-IP City Lite database and hardens the **Don't show for this address again** notification action. |
| [v1.4.8](CHANGELOG.md#v148) | Bumps the bundled panel asset so Home Assistant reloads the IPv4/IPv6 panel wording, and aligns Configure helper text with the live panel. |
| [v1.4.7](CHANGELOG.md#v147) | Tightens the legacy upgrade path so old `ban_allowlist` config entries are absorbed and removed automatically after IP Ban Manager starts. |
| [v1.4.6](CHANGELOG.md#v146) | Completes the IPv4/IPv6 polish pass with dual-stack local subnet detection, IPv6 notification actions, clearer exact-IP wording, and tighter per-address notification silencing. |
| [v1.4.5](CHANGELOG.md#v145) | Locks down the live panel status API and notification-silence action so both explicitly require a Home Assistant administrator. |
| [v1.4.4](CHANGELOG.md#v144) | Tightens backend lockout safety for default-deny mode, service calls, and panel/API option writes, with server-side threshold clamping. |
| [v1.4.3](CHANGELOG.md#v143) | Adds the `/config/ip_ban_manager.disabled` emergency file alongside `ip_ban_manager: disabled`, so SMB/file access can disable only IP Ban Manager without editing YAML. |
| [v1.4.2](CHANGELOG.md#v142) | Cleans up the emergency YAML disable path to `ip_ban_manager: disabled`, updates the Repair/README wording, and keeps the earlier emergency key accepted for compatibility. |
| [v1.4.1](CHANGELOG.md#v141) | Adds an emergency YAML disable switch, fixes hostname/default-deny matching for IPv4-mapped addresses, and keeps Configure opening the panel when the sidebar entry is hidden. |
| [v1.4.0](CHANGELOG.md#v140) | Adds the dedicated live management panel, optional sidebar access, guarded default-deny mode, local-subnet lockout protection, and a separate **Advanced** area for riskier controls. |
| [v1.3.5](CHANGELOG.md#v135) | Adds per-address muting for low-priority allowlisted failed-login notifications, while still escalating repeated failures from trusted sources. |
| [v1.3.4](CHANGELOG.md#v134) | Fixes managed blocked-network enforcement after Home Assistant reloads `ip_bans.yaml`, and avoids rewriting the native ban file during integration setup. |
| [v1.3.3](CHANGELOG.md#v133) | Adds Home Assistant Repairs for leftover legacy YAML and failed legacy-folder cleanup, while keeping cleanup files contained under `custom_components/ip_ban_manager/.cleanup`. |
| [v1.3.2](CHANGELOG.md#v132) | Tightens local-network lockout safety: blocking a detected local network now requires an allowlist entry that keeps that detected network reachable, not just one host inside it. |
| [v1.3.1](CHANGELOG.md#v131) | Improves legacy cleanup by absorbing old `ban_allowlist` config entries from the new config flow and moving stale old folders out of Home Assistant's loader path. |
| [v1.3.0](CHANGELOG.md#v130) | Safer first-run defaults, local-network lockout validation, earlier failed-login notification capture, and smarter clear-ban confirmation only when multiple bans would be removed. |
| [v1.2.15](CHANGELOG.md#v1215) | Fixes HACS installs by shipping only the real `ip_ban_manager` integration folder; old `ban_allowlist` YAML is still absorbed by IP Ban Manager. |
| [v1.2.14](CHANGELOG.md#v1214) | Fixes blank **Banned entries** submissions and adds a confirmation screen before clearing every exact IP ban. |
| [v1.2.13](CHANGELOG.md#v1213) | Optional **Allow automatic bans inside Allowed IPs** setting for carrier/VPN subnet allowlists where individual failed-login sources should still become exact Home Assistant bans. |
| [v1.2.12](CHANGELOG.md#v1212) | Safer legacy `ban_allowlist` cleanup: removes stale old-domain cards only after **IP Ban Manager** exists, with startup cleanup and regression tests. |
| [v1.2.11](CHANGELOG.md#v1211) | Removes stale old-domain `ban_allowlist` cards from the new **IP Ban Manager** config-entry startup path. |
| [v1.2.10](CHANGELOG.md#v1210) | Removes stale old-domain `ban_allowlist` cards once the new **IP Ban Manager** entry exists, while preserving first-time migration. |
| [v1.2.9](CHANGELOG.md#v129) | Clean CI release for the legacy `ban_allowlist` migration loader, with GitHub Actions formatting/lint fixes. |
| [v1.2.8](CHANGELOG.md#v128) | Restores a tiny old-domain compatibility loader so existing `ban_allowlist` entries migrate into **IP Ban Manager** instead of staying **Not loaded**. |
| [v1.2.7](CHANGELOG.md#v127) | Completes the visible migration by renaming old `ban_allowlist` / **IP Ban Allowlist** config entries to **IP Ban Manager** during setup. |
| [v1.2.6](CHANGELOG.md#v126) | Unified allowlisted-login wording with Home Assistant terminology: **Allowlisted login notifications** everywhere. |
| [v1.2.5](CHANGELOG.md#v125) | Setup polish for the **Allowlisted login notifications** label plus refreshed live Home Assistant screenshots for setup, allowlist management, and ban management. |
| [v1.2.4](CHANGELOG.md#v124) | Quieter allowlisted failed-login notifications with a matching **Allowlisted login notifications** option and notification link, while repeated failures still escalate. |
| [v1.2.3](CHANGELOG.md#v123) | Startup notification cleanup so existing Home Assistant HTTP notifications are normalized into the current branded format immediately. |
| [v1.2.2](CHANGELOG.md#v122) | Repair-message cleanup and embedded notification logo so branded IP Ban Manager notifications do not depend on Home Assistant URL routing. |
| [v1.2.1](CHANGELOG.md#v121) | HACS packaging fix so new installs load the real `ip_ban_manager` integration cleanly and absorb leftover YAML. |
| [v1.2.0](CHANGELOG.md#v120) | Public-ready release with managed **Blocked networks**, allowlist precedence, automatic-ban notification controls, diagnostics, branded notifications, and full `ip_ban_manager` domain migration. |
| [v1.1.2](CHANGELOG.md#v112) | README and HACS display polish, including a more reliable license badge. |
| [v1.1.1](CHANGELOG.md#v111) | Repository brand assets so HACS and Home Assistant can discover the integration icon where supported. |
| [v1.1.0](CHANGELOG.md#v110) | Managed **Blocked networks** for CIDR ranges and IPv4 wildcard shorthand, allowlist precedence over blocked networks, automatic-ban notification control, and blocked-network diagnostics. |
| [v1.0.0](CHANGELOG.md#v100) | First public IP Ban Manager release with config-flow setup, YAML import, live **Allowed IPs** and **Blocked IPs** editing, automatic-ban controls, services, diagnostics, and safer file handling. |
