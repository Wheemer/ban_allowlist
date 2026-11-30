const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

let Panel;
const values = new Map();
const timers = new Set();
const sessionStorage = {
  getItem: key => values.get(key) ?? null,
  setItem: (key, value) => values.set(key, value),
  removeItem: key => values.delete(key),
};

vm.runInNewContext(
  fs.readFileSync(path.join(__dirname, '../custom_components/ip_ban_manager/panel.js'), 'utf8'),
  {
    HTMLElement: class {},
    customElements: { get: () => undefined, define: (_, value) => { Panel = value; } },
    URLSearchParams,
    window: {
      addEventListener: () => {},
      removeEventListener: () => {},
      sessionStorage,
      setTimeout: (fn, ms) => {
        const timer = setTimeout(fn, ms);
        timers.add(timer);
        return timer;
      },
      clearTimeout: timer => {
        clearTimeout(timer);
        timers.delete(timer);
      },
      setInterval: () => 0,
      clearInterval: () => {},
    },
  }
);

const first = new Panel();
first._renderToast = () => {};
first._showToast('Show in sidebar applied.', 'success');
assert.ok(sessionStorage.getItem('ip_ban_manager.pending_toast'));

// Simulate Home Assistant replacing the panel element while changing sidebar state.
first.disconnectedCallback();
const enabled = { settings: { public_region_enabled: true } };
const disabled = { settings: { public_region_enabled: false } };
assert.equal(first._successToastType('set_options', enabled, disabled), 'warning');
assert.equal(first._successToastType('set_options', disabled, enabled), 'success');
assert.equal(first._successToastType('set_options', disabled, disabled), 'success');
for (const key of ['auto_ban_enabled', 'default_deny_enabled']) {
  assert.equal(first._successToastType('set_options', { settings: { [key]: true } }, { settings: { [key]: false } }), 'warning');
}
assert.equal(first._successToastType('set_options',
  { settings: { auto_ban_enabled: true, login_attempts_threshold: 5 } },
  { settings: { auto_ban_enabled: true, login_attempts_threshold: 0 } }), 'warning');
const proxy = (enabled, scope) => ({ nginx_proxy_manager: { enabled, protect_all_domains: scope } });
assert.equal(first._successToastType('set_options', proxy(true, true), proxy(true, false)), 'warning');
assert.equal(first._successToastType('set_options', proxy(true, true), proxy(false, true)), 'warning');
assert.equal(first._successToastType('npm_disconnect', proxy(true, true), proxy(false, false)), 'warning');
assert.equal(first._successToastType('set_options', proxy(false, true), proxy(false, false)), 'success');
assert.equal(first._successToastType('set_options',
  { settings: { ban_notifications_enabled: true } },
  { settings: { ban_notifications_enabled: false } }), 'success');
first._showToast('Public Region Lock: Disabled', 'warning');
first.disconnectedCallback();
const replacement = new Panel();
replacement._renderToast = () => {};
replacement._restoreToast();

assert.equal(replacement._toast, 'Public Region Lock: Disabled');
assert.equal(replacement._toastType, 'warning');
assert.ok(replacement._toastTimer);

replacement.disconnectedCallback();
for (const timer of timers) clearTimeout(timer);
console.log('Toasts survive Home Assistant panel re-registration for their remaining duration.');
