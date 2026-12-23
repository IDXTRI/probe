"""Settings that only make sense together: a firewall rule, an [rtsp] block, an object in a JSON file."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

ON = {"1", "on", "yes", "true", "enable", "enabled"}
OFF = {"0", "off", "no", "false", "disable", "disabled", "none"}
AT_HOME = re.compile(r"^(127\.|localhost\b|::1|\[::1\]|/|unix:)")  # only programs on the device itself can reach it
ADMIN_PORTS = {"21", "22", "23", "80", "443", "445", "554", "2323", "7547", "8000", "8080", "8081", "8443", "8888", "9000", "37777"}
HEAD = re.compile(r"^\[{1,3}([^\[\]]+)\]{1,3}$|^config\s+(\S.*)$")
LINES, OBJECTS = 5000, 2000  # a settings file is short; a file made to waste time is not
PAIR = re.compile(r"""^(?:(?:option|list|set|export)\s+)?["']?(?:([\w.\- ]*?[\w.\-])["']?\s*[=:]|([\w.\-]+)["']?\s)\s*(.*)$""")


@dataclass
class Section:
    name: str
    line: int = 0
    rows: list[tuple[str, str, int]] = field(default_factory=list)  # (name in small letters, value, line)

    def get(self, pattern: str) -> tuple[str, int] | None:
        return next(((v, n) for k, v, n in self.rows if re.fullmatch(pattern, k)), None)

    def value(self, pattern: str) -> str:
        found = self.get(pattern)
        return found[0].lower() if found else ""


def _clean(value: str) -> str:
    value = value.strip().rstrip(",;").strip()
    if value[:1] in ("'", '"'):
        return value[1:].partition(value[0])[0]
    return re.sub(r"\s+[#;].*$", "", value)


def _json(value: Any, name: str, text: str) -> Iterator[Section]:
    if isinstance(value, dict):
        s = Section(name)
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                yield from _json(v, str(k), text)
            else:
                # The place is where the name stands, searched after the name of the object around it.
                start = max(text.find(f'"{name}"'), 0) if name else 0
                at = text.find(f'"{k}"', start)
                plain = str(v).lower() if isinstance(v, bool) or v is None else str(v)
                s.rows.append((str(k).lower(), plain, text.count("\n", 0, max(at, 0)) + 1))
        yield s
    elif isinstance(value, list):
        for v in value[:200]:
            yield from _json(v, name, text)


def read(text: str) -> list[Section]:
    if text.lstrip()[:1] == "{":
        try:
            return list(islice(_json(json.loads(text), "", text), OBJECTS))
        except (ValueError, RecursionError):
            return []
    out = [Section("")]
    for n, row in enumerate(text.splitlines()[:LINES], 1):
        row = row.strip()
        if not row or row[0] in "#;" or len(row) > 2000:
            continue
        if m := HEAD.match(row):
            out.append(Section((m[1] or m[2]).strip("'\" ").lower(), n))
        elif m := PAIR.match(row):
            out[-1].rows.append(((m[1] or m[2]).lower(), _clean(m[3]), n))
    return out


def judge(path: str, text: str) -> Iterator[tuple[str, str, int]]:
    """(rule, level, line) for every weak group of settings."""
    base = path.rpartition("/")[2].lower()
    for s in read(text):
        # OpenWrt: a door in the firewall, from the internet to a page or a login
        if s.name.startswith(("rule", "redirect")) and s.value("src") == "wan" and s.value("target") == "accept" and s.value("enabled") not in OFF:
            door = s.get("dest_port")
            if door and ADMIN_PORTS & set(re.split(r"[\s,]+", door[0])) and not s.get("src_ip"):
                yield "open-to-internet", "stop", door[1]
        yield from _login(path, base, s)
        if re.search(r"update|upgrade|firmware|\bota\b", s.name or base):
            address = s.get(r"(.*[_.-])?(server|url|uri|host|address|source|feed|mirror)")
            if address and address[0].lower().startswith("http://"):
                yield "unsafe-update", "look", address[1]
        pin = s.get(r"(.*[_.-])?wps_?(device_?)?pin")
        if pin and re.fullmatch(r"\d{8}", pin[0]) and s.value(r"(.*[_.-])?wps_?(enabled?|mode|on)") not in OFF:
            yield "shared-pin", "look", pin[1]
        name = s.get(r"(.*[_.-])?ssid(_prefix)?")
        lock = s.get(r"(.*[_.-])?(encryption|security|auth_?mode)")
        if name and lock and lock[0].lower() in ("open", "none", "") and s.value("disabled") not in ON and s.value("enabled?") not in OFF:
            yield "open-wifi", "note", lock[1]
        if s.value(r"(service|persist)\.adb\.tcp\.port") not in ("", "0", "-1") and s.value(r"ro\.adb\.secure") in OFF:
            yield "open-shell", "stop", (s.get(r"(service|persist)\.adb\.tcp\.port") or ("", 1))[1]
    yield from _old_encryption(base, text)


def _login(path: str, base: str, s: Section) -> Iterator[tuple[str, str, int]]:
    """A service on the network that asks for no login."""
    if base in ("smb.conf", "smb.conf.template", "ksmbd.conf"):
        guest = s.get(r"guest ?ok|public|guest_ok")
        if s.name not in ("global", "", "printers", "print$", "ipc$") and guest and guest[0].lower() in ON:
            yield "no-login", "look", guest[1]
        return
    lock = s.get(r"(.*[_.-])?(require|needs?)_?(admin_?|user_?)?(auth\w*|login|password|token)|(auth|login|password|token)_?(is_?)?required")
    if not lock:
        # "auth = none" is about a login only where something listens
        lock = s.get(r"(rtsp_?|http_?|web_?|api_?|onvif_?)?(auth|authentication|auth_?(type|method|enabled?))")
        if lock and not s.get(r"(.*[_.-])?(port|listen|bind|listen_?addr\w*|bind_?addr\w*)"):
            return
    if not lock or lock[0].lower() not in OFF or s.value("enabled?") in OFF:
        return
    where = s.value(r"(.*[_.-])?(listen|bind|host|address|listen_?addr\w*|bind_?addr\w*|interface)")
    if AT_HOME.match(where) or where == "lo":
        return
    video = "rtsp" in s.name + base or s.value("port") == "554"
    yield "no-login", "stop" if video else "look", lock[1]


def _old_encryption(base: str, text: str) -> Iterator[tuple[str, str, int]]:
    for n, row in enumerate(text.splitlines()[:LINES], 1):
        row = row.partition("#")[0].strip().rstrip(";")
        if m := re.match(r"(?i)(ssl_protocols|SSLProtocol|tls_?versions?|ssl_?min\w*|tls_?min\w*|min_?tls\w*)[\s=:\"']+(.+)", row):
            on = {w.lower().lstrip("+") for w in re.split(r"[\s,\"']+", m[2]) if w and w[0] not in "-!"}
            if on & {"sslv2", "sslv3"}:
                yield "old-encryption", "look", n
            elif on & {"tlsv1", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1"}:
                yield "old-encryption", "note", n
        elif m := re.match(r"(?i)(KexAlgorithms|Ciphers|MACs)\s+([^-\s]\S*)", row):  # a leading "-" takes them away
            if base.startswith("ssh") and re.search(r"group1-sha1|3des|arcfour|blowfish|hmac-md5", m[2], re.I):
                yield "old-encryption", "look", n
        elif base.startswith("smb") and re.match(r"(?i)(server )?min protocol\s*=\s*(NT1|LANMAN\d?|CORE\w*)\b", row):
            yield "old-encryption", "look", n
