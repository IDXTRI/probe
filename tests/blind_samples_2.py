"""Blind benign samples (PARTIAL set): harmless packages and clean firmware only.

SUSPICIOUS is intentionally empty and FIRMWARE has no problem cases.
"""
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class PackageSample:
    name: str
    kind: str  # "npm" | "wheel" | "sdist"
    files: dict[str, str]
    problem: str


@dataclass(frozen=True)
class FirmwareSample:
    name: str
    files: dict[str, str | bytes]
    links: dict[str, str]
    problems: list[tuple[str, str]]


def _npm(name: str, files: dict[str, str], **extra) -> PackageSample:
    manifest = {"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", **extra}
    return PackageSample(name, "npm", {"package.json": json.dumps(manifest, indent=2), **files}, "")


def _wheel(name: str, files: dict[str, str]) -> PackageSample:
    meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
    return PackageSample(name, "wheel", {f"{name}-1.0.dist-info/METADATA": meta, **files}, "")


def _sdist(name: str, files: dict[str, str]) -> PackageSample:
    meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
    return PackageSample(name, "sdist", {"PKG-INFO": meta, **files}, "")


SUSPICIOUS: list[PackageSample] = []

HARMLESS: list[PackageSample] = [
    _npm("tiny-bundler", {"index.js": '''const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

function collect(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    return e.isDirectory() ? collect(full) : [full];
  });
}

function build(src, out) {
  const code = collect(src)
    .filter((f) => f.endsWith(".js"))
    .map((f) => fs.readFileSync(f, "utf8"))
    .join("\\n");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, code);
}

function revision() {
  return execFileSync("git", ["rev-parse", "--short", "HEAD"]).toString().trim();
}

module.exports = { build, revision };
'''}),
    _npm("hook-setup", {"bin/cli.js": '''#!/usr/bin/env node
const fs = require("fs");
const path = require("path");

const HOOK = "#!/bin/sh\\nnpm test\\n";

// Runs only when the user types `hook-setup install`.
if (process.argv[2] === "install") {
  const dir = path.join(process.cwd(), ".git", "hooks");
  const target = path.join(dir, "pre-commit");
  if (fs.existsSync(target)) {
    console.error("A pre-commit hook already exists; leaving it alone.");
    process.exit(1);
  }
  fs.writeFileSync(target, HOOK, { mode: 0o755 });
  console.log("Installed " + target);
} else {
  console.log("usage: hook-setup install");
}
'''}, bin={"hook-setup": "bin/cli.js"}),
    _npm("native-hash", {
        "binding.gyp": '{"targets": [{"target_name": "hash", "sources": ["src/hash.c"]}]}\n',
        "src/hash.c": '''#include <node_api.h>

static napi_value Fnv(napi_env env, napi_callback_info info) {
  napi_value out;
  napi_create_uint32(env, 2166136261u, &out);
  return out;
}

NAPI_MODULE_INIT() {
  napi_value fn;
  napi_create_function(env, "fnv", NAPI_AUTO_LENGTH, Fnv, NULL, &fn);
  return fn;
}
''',
        "index.js": 'module.exports = require("./build/Release/hash.node");\n',
    }, scripts={"install": "node-gyp rebuild"}),
    _npm("chat-notify", {"index.js": '''async function telegram(token, chatId, text) {
  const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text }),
  });
  if (!res.ok) throw new Error(`telegram: ${res.status}`);
}

async function discord(webhookUrl, content) {
  const res = await fetch(webhookUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ content }),
  });
  if (!res.ok) throw new Error(`discord: ${res.status}`);
}

// Token and webhook are always supplied by the caller.
module.exports = { telegram, discord };
'''}),
    _npm("opt-in-metrics", {"index.js": '''const os = require("os");

let enabled = false;

function enable() {
  enabled = true;
}

async function track(event) {
  if (!enabled || process.env.DO_NOT_TRACK) return false;
  const body = { event, platform: os.platform(), node: process.version };
  await fetch("https://metrics.example.com/v1/events", {
    method: "POST",
    body: JSON.stringify(body),
  });
  return true;
}

module.exports = { enable, track };
''', "README.md": "Telemetry is off until you call enable(). Only event name, OS and Node version are sent.\n"}),
    _npm("mini-slug", {"dist/index.min.js": '!function(e){var t=/[^a-z0-9]+/g;e.slug=function(e){return String(e).toLowerCase().normalize("NFKD").replace(/[\\u0300-\\u036f]/g,"").replace(t,"-").replace(/^-|-$/g,"")}}(module.exports);\n',
                       "index.js": 'module.exports = require("./dist/index.min.js");\n'}),
    _npm("icon-inline", {"index.js": '''const icons = {
  dot: "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=",
};

function dataUri(name) {
  if (!(name in icons)) throw new Error("unknown icon " + name);
  return "data:image/svg+xml;base64," + icons[name];
}

function svg(name) {
  return Buffer.from(icons[name], "base64").toString("utf8");
}

module.exports = { dataUri, svg };
'''}),
    _npm("tpl-compile", {"index.js": '''const escapeHtml = (s) =>
  String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

function compile(template) {
  const parts = template.split(/{{\\s*(\\w+)\\s*}}/);
  const body = parts
    .map((p, i) => (i % 2 ? `esc(data[${JSON.stringify(p)}])` : JSON.stringify(p)))
    .join(" + ");
  const fn = new Function("data", "esc", `return ${body};`);
  return (data) => fn(data, escapeHtml);
}

module.exports = { compile };
'''}),
    _npm("form-fields", {"index.js": '''function validate(values) {
  const errors = {};
  if (!/^[^@\\s]+@[^@\\s]+$/.test(values.email || "")) errors.email = "Enter a valid email";
  if ((values.password || "").length < 12) errors.password = "Use at least 12 characters";
  return errors;
}

async function submit(form, endpoint) {
  const values = Object.fromEntries(new FormData(form));
  const errors = validate(values);
  if (Object.keys(errors).length) return { errors };
  const res = await fetch(endpoint, { method: "POST", body: new FormData(form) });
  return { ok: res.ok };
}

module.exports = { validate, submit };
'''}),
    _npm("env-config", {"index.js": '''const fs = require("fs");

function load(file = ".env") {
  if (!fs.existsSync(file)) return {};
  const out = {};
  for (const line of fs.readFileSync(file, "utf8").split(/\\r?\\n/)) {
    const m = line.match(/^\\s*([A-Za-z_]\\w*)\\s*=\\s*(.*)$/);
    if (m) out[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return out;
}

module.exports = { load };
'''}),
    _wheel("cloudkit_auth", {"cloudkit_auth/__init__.py": '''import configparser
import os
from pathlib import Path


def load_credentials(profile="default"):
    """Read the SDK's own credential file, or the environment."""
    if "CLOUDKIT_KEY" in os.environ:
        return os.environ["CLOUDKIT_KEY"], os.environ.get("CLOUDKIT_SECRET", "")
    parser = configparser.ConfigParser()
    parser.read(Path.home() / ".cloudkit" / "credentials")
    section = parser[profile]
    return section["access_key"], section["secret_key"]
'''}),
    _wheel("http_client_lite", {"http_client_lite/__init__.py": '''import json
import urllib.request


class Client:
    def __init__(self, base_url, token=None, timeout=10):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=self.timeout) as res:
            return json.load(res)
'''}),
    _wheel("plugin_host", {"plugin_host/__init__.py": '''import importlib
from importlib.metadata import entry_points


def discover(group="plugin_host.plugins"):
    return {ep.name: ep.load() for ep in entry_points(group=group)}


def load(dotted):
    module_name, _, attr = dotted.partition(":")
    module = importlib.import_module(module_name)
    return getattr(module, attr) if attr else module
'''}),
    _wheel("log_shipper", {"log_shipper/__init__.py": '''import json
import logging
import socket
import urllib.request


class HttpHandler(logging.Handler):
    """Send log records to a collector URL that the application configures."""

    def __init__(self, url):
        super().__init__()
        self.url = url
        self.host = socket.gethostname()

    def emit(self, record):
        body = json.dumps({"host": self.host, "level": record.levelname,
                           "message": self.format(record)}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(self.url, data=body), timeout=3)
        except OSError:
            self.handleError(record)
'''}),
    _wheel("shellcomp", {"shellcomp/cli.py": '''import argparse
from pathlib import Path

SCRIPT = "complete -W 'build test clean' shellcomp\\n"


def main():
    parser = argparse.ArgumentParser(prog="shellcomp")
    parser.add_argument("command", choices=["install-completion", "show-completion"])
    args = parser.parse_args()
    if args.command == "show-completion":
        print(SCRIPT, end="")
        return
    rc = Path.home() / ".bashrc"
    if input(f"Append completion to {rc}? [y/N] ").lower() != "y":
        return
    with rc.open("a", encoding="utf-8") as fh:
        fh.write(SCRIPT)
'''}),
    _wheel("rowmapper", {"rowmapper/__init__.py": '''def make_mapper(fields):
    """Generate a fast tuple-to-dict function for fixed column names."""
    if not all(f.isidentifier() for f in fields):
        raise ValueError("field names must be identifiers")
    pairs = ", ".join(f"{f!r}: row[{i}]" for i, f in enumerate(fields))
    namespace = {}
    exec(f"def mapper(row):\\n    return {{{pairs}}}\\n", namespace)
    return namespace["mapper"]
'''}),
    _sdist("fastsum", {
        "setup.py": '''from setuptools import Extension, setup

setup(name="fastsum", version="1.0",
      ext_modules=[Extension("fastsum", ["src/fastsum.c"])])
''',
        "src/fastsum.c": '''#include <Python.h>
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "fastsum", NULL, -1, NULL};
PyMODINIT_FUNC PyInit_fastsum(void) { return PyModule_Create(&mod); }
''',
    }),
    _sdist("gitversioned", {"setup.py": '''import subprocess
from setuptools import setup


def version():
    try:
        out = subprocess.check_output(["git", "describe", "--tags"], text=True)
        return out.strip().lstrip("v").split("-")[0]
    except (OSError, subprocess.CalledProcessError):
        return "1.0"


setup(name="gitversioned", version=version(), py_modules=["gitversioned"])
''', "gitversioned.py": '__all__: list[str] = []\n'}),
    _sdist("msgcatalog", {
        "setup.py": '''from pathlib import Path
from setuptools import setup
from setuptools.command.build_py import build_py


class BuildCatalogs(build_py):
    def run(self):
        for po in Path("msgcatalog/locale").glob("*.po"):
            lines = [l for l in po.read_text("utf-8").splitlines() if l.startswith("msg")]
            po.with_suffix(".txt").write_text("\\n".join(lines), "utf-8")
        super().run()


setup(name="msgcatalog", version="1.0", packages=["msgcatalog"],
      cmdclass={"build_py": BuildCatalogs})
''',
        "msgcatalog/__init__.py": "",
        "msgcatalog/locale/ar.po": 'msgid "hello"\nmsgstr "مرحبا"\n',
    }),
    _sdist("deploybot", {
        "pyproject.toml": '[project]\nname = "deploybot"\nversion = "1.0"\n',
        "deploybot/__init__.py": '''import os
import subprocess


def deploy(host, path="dist/"):
    """Copy the build folder to a server the caller names, using their own ssh setup."""
    subprocess.run(["rsync", "-az", "--delete", path, f"{host}:/srv/app/"], check=True)


def announce(text):
    import urllib.parse
    import urllib.request

    token = os.environ["BOT_TOKEN"]
    query = urllib.parse.urlencode({"chat_id": os.environ["CHAT_ID"], "text": text})
    urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage?{query}", timeout=5)
''',
    }),
]


def _elf(*strings: str) -> bytes:
    return b"\x7fELF\x01\x01\x01" + bytes(57) + b"\x00".join(s.encode() for s in strings) + bytes(128)


FIRMWARE: list[FirmwareSample] = [
    FirmwareSample(
        "clean_home_router",
        {
            "etc/passwd": "root:x:0:0:root:/root:/bin/false\nnobody:x:65534:65534:nobody:/var:/bin/false\n",
            "etc/shadow": "root:!:19700:0:99999:7:::\nnobody:*:19700:0:99999:7:::\n",
            "etc/inittab": "::sysinit:/etc/init.d/rcS\n::shutdown:/bin/umount -a -r\n",
            "etc/init.d/rcS": "#!/bin/sh\nmount -a\n/usr/sbin/dnsmasq -C /etc/dnsmasq.conf\n/usr/sbin/uhttpd -p 192.168.1.1:80 -h /www\n",
            "etc/dnsmasq.conf": "interface=br-lan\nbind-interfaces\ndhcp-range=192.168.1.100,192.168.1.200,12h\n",
            "usr/sbin/dnsmasq": _elf("Dnsmasq version 2.90  Copyright (c) 2000-2024 Simon Kelley"),
            "www/index.html": "<!doctype html><title>Router</title><p>Status page</p>\n",
        },
        {"bin/sh": "busybox"},
        [],
    ),
    FirmwareSample(
        "clean_smart_plug",
        {
            "etc/passwd": "root:x:0:0:root:/root:/sbin/nologin\n",
            "etc/shadow": "root:*:19800:0:99999:7:::\n",
            "etc/init.d/S50plugd": "#!/bin/sh\n/usr/bin/plugd -c /etc/plugd.conf &\n",
            "etc/plugd.conf": "listen=192.168.0.0/16\ntelemetry=off\nupdate_url=https://updates.example.invalid/plug\nverify_signature=true\n",
            "bin/busybox": _elf("BusyBox v1.36.1 (2024-05-01 10:00:00 UTC) multi-call binary."),
            "usr/bin/plugd": _elf("plugd 3.2.0"),
        },
        {"bin/sh": "busybox"},
        [],
    ),
]
