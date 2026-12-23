"""The firmware lens: what is inside a router or camera image, and what its owner should know."""
from __future__ import annotations

import math
import re
import struct
from collections import Counter

from .. import crypt, squashfs, unpack
from ..code import rules, shell
from ..model import Entry, Fact, Finding, Gap, Part, Report
from ..unpack import MB, Budget, Tree
from . import parts, sections

KB = 1024
KEY = re.compile(rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----")
KEY_FILES = re.compile(r"(dropbear_\w+_host_key|ssh_host_\w+_key)$")
SHELLS = r"(?:/\S*/)?(?:ba|a|da)?sh\b"
TEXT_PLACES = re.compile(r"(^|/)(etc|www|web|usr/share|usr/lib/lua|usr/etc|etc_ro|mnt|home|var|opt|config|init|sbin|bin|usr/s?bin|root)(/|$)")
SECRET_NAME = r"[\w.-]*(?:passw(?:or)?d|pwd|passphrase|psk|secret|api_?key|token|community)[\w.-]*"
# A setting is a name and a value and nothing else on the line. That leaves out sentences and program code.
SECRET_LINE = re.compile(
    rf"""(?ix)^(?:(?:export|local|readonly|set|option|var|const|let)\s+)?["']?({SECRET_NAME})["']?
        \s*(?:=|:|\s)\s*(["']?)([^\s"'<>;,]{{3,80}})\2\s*[,;]?\s*(?:\#.*)?$""")
SECRET_INSIDE = re.compile(rf"""(?i)(?:^|[\s,;&?'"-])({SECRET_NAME})=(["']?)([^\s"'<>;,&]{{3,80}})\2""")  # mount -o user=a,password=b
CODE = re.compile(r"\.(uc|ut|lua|py|php|asp|pl|json|tmpl|tpl)$")  # here a value without quotes is a variable
ABOUT = re.compile(r"(?i)(file|path|dir|len|length|size|type|mode|hash|policy|expire\w*|timeout|age|min|max)$")  # wpa_psk_file, password_length
NOT_SECRET = re.compile(r"^(\$|%|\{|<|/|\*+$|x+$|none$|null$|true$|false$|yes$|no$|on$|off$|auto$|required$|sufficient$|include$|password$|passwd$|file$|files$|compat$"
                        r"|open$|bool$|string$|u?integer$|list$|disabled?$|enabled?$|\w+\(|pam_|option$|text$|input|string|\d$|and$|for$|the$|is$|not$|to$|or$|must$|\w+\.(so|conf|html?|js|lua|sh|c|key|pem|crt)$)", re.I)
WIDE = re.compile(r"\b0\.0\.0\.0\b|\[::\]")


def looks_like(data: bytes) -> bool:
    """Is this worth opening with the firmware lens?"""
    if data[:4] in (b"hsqs", b"sqsh", b"\x27\x05\x19\x56", b"HDR0", b"UBI#", b"\x85\x19\x03\x20", b"\x19\x85\x20\x03") or data[:6] == b"070701":
        return True
    return any(squashfs.read_super(data, m.start()) for m in re.finditer(b"hsqs", data[:128 * MB])) or data.find(b"\x27\x05\x19\x56", 0, 4 * MB) >= 0


# --- taking the image apart ------------------------------------------------------------------------------------------

def take_apart(data: bytes, report: Report, budget: Budget, tree: Tree, base: str = "", depth: int = 0) -> None:
    """Find known pieces anywhere in the image. Pieces are recorded for the top level only, files always."""
    found: list[Part] = []
    taken: list[tuple[int, int]] = []

    def free(at: int) -> bool:
        return not any(a <= at < b for a, b in taken)

    def place(name: str) -> str:
        n = sum(1 for p in found if p.kind.startswith("files"))
        root = f"{base}{name}" if base or n else ""
        return root

    def keep(inner: Tree, name: str) -> None:
        root = place(name)
        for path, entry in inner.files.items():
            tree.put(f"{root}/{path}" if root else path, entry)
        for written, why in inner.escapes:
            report.add(Finding("escapes", "stop", rules.show(written, 200), 0, rules.show(written), "", {"what": why}))
        tree.gaps.extend(inner.gaps)

    if len(data) > 28 and data[:4] == b"HDR0":
        size, _, _, a, b, c = struct.unpack_from("<IIIIII", data, 4)
        found.append(Part("trx", 0, 28, f"{size} bytes, pieces at {a}, {b}, {c}"))
    for m in re.finditer(rb"\x27\x05\x19\x56", data):
        at = m.start()
        if len(data) < at + 64:
            continue
        size = struct.unpack_from(">I", data, at + 12)[0]
        name = data[at + 32:at + 64].split(b"\0")[0]
        if size and size <= len(data) and all(32 <= c < 127 for c in name):
            found.append(Part("uimage", at, 64, name.decode("ascii")))
    for m in re.finditer(b"hsqs", data):
        at = m.start()
        sb = squashfs.read_super(data, at)
        if sb is None or not free(at):
            continue
        end = min(len(data), at + sb.size)
        inner = squashfs.read_squashfs(data[at:end], budget)
        keep(inner, f"squashfs-{at:x}")
        found.append(Part("files-squashfs", at, end - at, f"{len(inner.files)} files, {squashfs.COMPRESSION.get(sb.comp, '?')}"))
        taken.append((at, end))
        if end - at < sb.size:
            tree.gaps.append(Gap("cut-short", base or report.name))
    for m in re.finditer(b"070701", data):
        at = m.start()
        if not free(at):
            continue
        inner, used = unpack.read_cpio(data[at:], budget)
        if inner.files:
            keep(inner, f"cpio-{at:x}")
            found.append(Part("files-cpio", at, used, f"{len(inner.files)} files"))
            taken.append((at, at + used))
    if depth < budget.depth:
        # A kernel header names the packing of what follows it. Then every place that looks like the start of a packed stream.
        places = [(p.offset + 64, {1: "gzip", 2: "bzip2", 3: "lzma"}.get(data[p.offset + 31], "")) for p in found if p.kind == "uimage"]
        named = {at for at, kind in places if kind}
        places = [(at, kind) for at, kind in places if kind]
        places += [(m.start(), kind) for magic, kind, _ in unpack.STREAMS for m in re.finditer(re.escape(magic), data)]
        for at, kind in places:
            if not free(at) or kind == "lzma" and not _lzma_header(data, at):
                continue
            stream = unpack.open_stream(data[at:], budget, kind if at in named else "")
            if not stream or len(stream[1]) < 64 or stream[2] < 32:
                continue
            _, body, used = stream
            taken.append((at, at + used))
            found.append(Part(f"packed-{kind}", at, used, f"{len(body)} bytes inside"))
            if unpack.is_tar(body):
                keep(unpack.read_tar(body, budget), f"tar-{at:x}")
            else:
                tree.put(f"{base}unpacked-{at:x}", Entry(body))
                take_apart(body, report, budget, tree, f"{base}unpacked-{at:x}!/", depth + 1)
    for magic, kind in ((b"UBI#", "ubi"), (b"sqsh", "squashfs-old"), (b"\x85\x19\x01\xe0", "jffs2"), (b"\x85\x19\x02\xe0", "jffs2"), (b"-rom1fs-", "romfs"),
                        (b"\x45\x3d\xcd\x28", "cramfs")):
        at = data.find(magic)
        if at >= 0 and free(at):
            found.append(Part(kind, at, 0))
            tree.gaps.append(Gap("no-reader", base or report.name, f"{kind} at {at:#x}"))
    if depth == 0:
        report.parts = _fill(sorted(found, key=lambda p: p.offset), data, tree, report)


def _lzma_header(data: bytes, at: int) -> bool:
    head = data[at:at + 13]
    if len(head) < 13:
        return False
    dictionary, size = struct.unpack("<IQ", head[1:])
    return bool(1 << 16 <= dictionary <= 1 << 26 and (size == (1 << 64) - 1 or 64 <= size < 256 * MB))


def _fill(found: list[Part], data: bytes, tree: Tree, report: Report) -> list[Part]:
    """Name the stretches between known pieces. A long stretch of noise is probably encrypted, and we say so."""
    out: list[Part] = []
    pos = 0
    for p in [*found, Part("end", len(data), 0)]:
        if p.offset - pos >= 4 * KB:
            gap = data[pos:p.offset]
            kind = "empty" if len(set(gap[:MB])) <= 2 else "noise" if entropy(gap) > 7.9 else "other"
            out.append(Part(kind, pos, len(gap)))
            if kind == "noise" and len(gap) > 32 * KB:
                tree.gaps.append(Gap("noise", report.name, f"{len(gap)} bytes at {pos:#x}"))
        if p.kind != "end":
            out.append(p)
        pos = max(pos, p.offset + p.size)
    return out


def entropy(data: bytes) -> float:
    sample = data[:256 * KB]
    if not sample:
        return 0.0
    return -sum(n / len(sample) * math.log2(n / len(sample)) for n in Counter(sample).values())


# --- looking at the files --------------------------------------------------------------------------------------------

class Device:
    def __init__(self, report: Report, tree: Tree) -> None:
        self.r, self.files = report, tree.files
        self.roots = sorted({p[:-len("etc/passwd")] for p in self.files if p.endswith("etc/passwd")} | {""}, key=len)

    def add(self, rule: str, level: str, path: str, line: int = 0, snippet: str = "", **values: str) -> None:
        self.r.add(Finding(rule, level, path, line, rules.show(snippet), "", {k: rules.show(v, 300) for k, v in values.items()}))

    def text(self, path: str) -> str:
        """Follows a link inside the image, never outside it."""
        for _ in range(8):
            e = self.files.get(path)
            if e is None:
                return ""
            if not e.link:
                return e.data.decode("utf-8", "replace") if b"\0" not in e.data[:4096] else ""
            folder = path.rsplit("/", 1)[0] if "/" in path else ""
            path = unpack.clean(e.link if e.link.startswith("/") else f"{folder}/{e.link}")[0]
        return ""

    def run(self) -> None:
        self.who()
        for path in list(self.files):
            if re.search(r"(^|/)etc(_ro)?/(shadow|passwd)$", path) or re.search(r"(^|/)(shadow|passwd)$", path) and "/etc" in "/" + path:
                self.accounts(path)
        for path, entry in list(self.files.items()):
            if entry.link or not entry.data:
                continue
            data = entry.data
            self.keys(path, data)
            if data[:4] == b"\x7fELF" or b"\0" in data[:4096]:
                self.program(path, data)
                continue
            if len(data) > 4 * MB:
                continue
            text = data.decode("utf-8", "replace")
            if re.search(r"(^|/)(cgi-bin|cgi)/|\.cgi$", path):
                self.web(path, text)
            if re.search(r"(^|/)(inetd\.conf|xinetd\.d/\S+)$", path):
                self.inetd(path, text)
            elif path.endswith("inittab"):
                self.inittab(path, text)
            elif data[:2] == b"#!" or re.search(r"(^|/)(init\.d|rc\.d|rcS\.d|rc\w*|cron\S*|init)(/|$)|\.sh$|(^|/)rc\.\w+$|(^|/)rcS$|(^|/)profile$|crontabs?/", path):
                self.script(path, text)
            self.settings(path, text)

    def who(self) -> None:
        for name in ("etc/openwrt_release", "etc/os-release", "usr/lib/os-release"):
            for root in self.roots:
                text = self.text(root + name)
                if m := re.search(r"^(?:DISTRIB_DESCRIPTION|PRETTY_NAME)=['\"]?([^'\"\n]+)", text, re.M):
                    self.r.about.setdefault("system", rules.show(m[1], 100))

    def accounts(self, path: str) -> None:
        shadow = path.endswith("shadow")
        has_shadow = path[:-len("passwd")] + "shadow" in self.files if not shadow else True
        passwd = self.text(path[:-len("shadow")] + "passwd") if shadow else self.text(path)
        shells = {f[0]: f[-1] for row in passwd.splitlines() if len(f := row.split(":")) >= 7}
        for n, row in enumerate(self.text(path).splitlines(), 1):
            f = row.split(":")
            if len(f) < 2 or not f[0] or row.startswith("#"):
                continue
            user, stored = f[0], f[1]
            if not shadow and len(f) >= 7 and f[2] == "0" and user != "root":
                self.add("second-root", "stop", path, n, row if stored in ("x", "*", "!") else f"{user}:***:{':'.join(f[2:])}", user=user)
            blocked = re.search(r"/(nologin|false|sync|halt|shutdown)$", shells.get(user, "")) is not None
            if stored == "" and not blocked and (shadow or len(f) >= 7):
                self.add("no-password", "stop", path, n, row, user=user)
                continue
            if stored in ("x",) and has_shadow:
                continue
            style = crypt.style(stored)
            if style == "locked" or not stored:
                continue
            word = crypt.guess(stored)
            hidden = f"{user}:{stored[:6]}..."
            if word is not None:
                self.add("default-password", "look" if blocked else "stop", path, n, hidden, user=user, word=word or "(empty)")
            elif not blocked:
                self.add("built-in-password", "look", path, n, hidden, user=user)
                if style in ("des", "old"):
                    self.add("old-hash", "note", path, n, hidden, user=user)

    def keys(self, path: str, data: bytes) -> None:
        if m := KEY.search(data):
            if data.count(b"-----BEGIN") > 8 or b"ENCRYPTED" in m[1]:
                return
            body = data[m.end():m.end() + 200]
            if data[:4] == b"\x7fELF" and not re.match(rb"\s*\n?[A-Za-z0-9+/=]{16}", body):
                return  # a program that can write keys, not a key
            self.add("private-key", "stop", path, data.count(b"\n", 0, m.start()) + 1 if b"\0" not in data[:512] else 0,
                     m[0].decode() + " ...", what=m[1].decode())
        elif KEY_FILES.search(path) and len(data) > 32:
            self.add("private-key", "stop", path, 0, "", what="SSH host key")
        if path.endswith("authorized_keys") and (m := re.search(rb"^(?:ssh-|ecdsa-)\S+ \S+ ?(.*)$", data, re.M)):
            self.add("left-in-login", "stop", path, data.count(b"\n", 0, m.start()) + 1, m[0].decode("utf-8", "replace")[:80],
                     what=m[1].decode("utf-8", "replace") or "no name")

    def program(self, path: str, data: bytes) -> None:
        for p, version, _ in parts.find(data):
            self.r.facts.append(Fact("contains", f"{p.name} {version}", path))
            seen = set()
            for h in parts.affected(p, version):
                if h.cve not in seen:
                    seen.add(h.cve)
                    self.add("known-hole", "look", path, 0, f"{p.name} {version}", what=f"{p.name} {version}", cve=h.cve, en=h.en, ar=h.ar)
            if p.name in parts.ABANDONED:
                self.add("abandoned", "look", path, 0, f"{p.name} {version}", what=f"{p.name} {version}")
            if p.name == "Linux" and parts.key(version) < parts.key("4.4"):
                self.add("old-kernel", "look", path, 0, f"Linux {version}", what=version)
        for m in re.finditer(rb"(?:telnetd|utelnetd|nc|ncat)\b[^\0\n]{0,40}\s-[le]\s?" + SHELLS.encode(), data):
            self.add("open-shell", "stop", path, 0, m[0].decode("utf-8", "replace"))

    # -- services --

    def service(self, path: str, line: int, text: str) -> None:
        command = text.strip()
        if re.match(r"(echo|printf|logger|#|test\b|\[)", command) and not re.search(r"&&|;|\|", command):
            return
        lan = re.search(r"-b\s*(127\.|192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)|\blocalhost\b|\b-i\s*(br|lan)", command) is not None
        if re.search(rf"\b(?:u?telnetd|nc|ncat|busybox nc)\b.*\s-[le]\s*{SHELLS}", command):
            self.add("open-shell", "stop", path, line, command)
        elif re.search(r"(^|[\s/;&|=\"'])u?telnetd\b(?!\S*\.pid)", command) and not re.search(r"\b(killall|kill|pkill|rm|pidof|stop)\b", command):
            self.add("telnet", "look" if lan else "stop", path, line, command)
        elif re.search(r"\b\w*(debug|dbg|root|back)_?(shell|sh|door)\w*\b", command):
            self.add("open-shell", "stop", path, line, command)
        elif m := re.search(r"(^|[\s/;&|])(v?s?ftpd|tftpd|in\.tftpd|rlogind|rshd|in\.rlogind|adbd|gdbserver|pure-ftpd|proftpd|bftpd)\b", command):
            if not re.search(r"\b(killall|kill|pkill|rm|pidof|stop)\b", command):
                debug = m[2] in ("adbd", "gdbserver")
                self.add("debug-service" if debug else "old-service", "stop" if debug else "look", path, line, command, what=m[2])

    def script(self, path: str, text: str) -> None:
        for line, command in shell.lines(text):
            self.service(path, line, command)
            if re.search(r"(^|[\s/;&|])(mini)?upnpd\b", command) and not re.search(r"\b(killall|kill|pkill|rm|pidof|stop)\b", command):
                self.add("opens-doors", "look", path, line, command)
            for rule, detail in shell.judge(command):
                if rule in ("pipe-to-shell", "reverse-shell", "hidden-command"):
                    self.add(rule, "stop", path, line, command, what=detail, hidden=detail if rule == "hidden-command" else "")
            if re.search(r"\b(wget|curl|tftp|ftpget)\b", command) and re.search(r"\bhttp://|\btftp\b|\bftpget\b|(-k|--insecure|--no-check-certificate)\b", command):
                if re.search(r"firmware|upgrade|update|\.bin\b|\.img\b|\.sh\b|mtd|sysupgrade|\.tgz|\.tar", command, re.I):
                    self.add("unsafe-update", "look", path, line, command)
            if re.search(r"--dport\s+(22|23|80|443|8080|7547|2323)\b.*-j\s+ACCEPT", command) and re.search(r"-i\s*(eth0|wan|ppp|eth1|vlan2)\S*|\bWAN\b", command):
                self.add("open-to-internet", "stop", path, line, command)
            if m := re.search(r"\b(?:echo|printf)\s+(?:-e\s+)?[\"']?([\w-]+):([^\s\"'|\\]+)(?:\\n)?[\"']?\s*\|\s*chpasswd", command):
                word: str | None = m[2]
                if v := re.fullmatch(r"\$\{?(\w+)\}?", m[2]):  # a variable: typed in by the owner, made at random, or fixed further up?
                    fixed = re.search(rf"""(?m)^\s*(?:export\s+|local\s+)?{v[1]}=(["']?)([\w.@!#%+-]+)\1\s*(?:[;#].*)?$""", text)
                    word = fixed[2] if fixed else None
                if word and "$(" not in word:
                    self.add("setting-password", "stop", path, line, command, what=f"{m[1]} / {word}")

    def web(self, path: str, text: str) -> None:
        """A page script that passes something from the visitor's request to a shell."""
        asked = r"\$\{?(QUERY_STRING|HTTP_|FORM_|REQUEST_|POST_|GET_|CMD|cmd)\w*"
        for line, command in shell.lines(text):
            if re.search(rf"\b(eval|(ba|a)?sh\s+-c|system|exec)\b[^\n]*({asked}|\$\(cat\)|`cat`)", command) or re.match(rf"[\"']?({asked})", command):
                self.add("web-command", "stop", path, line, command)

    def inetd(self, path: str, text: str) -> None:
        for n, row in enumerate(text.splitlines(), 1):
            row = row.strip()
            if not row or row.startswith("#"):
                continue
            if re.search(rf"\s{SHELLS}(\s+-i)?\s*$", row):
                self.add("open-shell", "stop", path, n, row)
            else:
                self.service(path, n, row)

    def inittab(self, path: str, text: str) -> None:
        for n, row in enumerate(text.splitlines(), 1):
            f = row.split(":", 3)
            if row.startswith("#") or len(f) < 4:
                continue
            if re.match(rf"-?{SHELLS}(\s|$)", f[3].strip()) and f[2] in ("respawn", "askfirst", "sysinit", "once"):
                self.add("cable-shell", "look", path, n, row)
            else:
                self.service(path, n, f[3])

    # -- settings --

    def settings(self, path: str, text: str) -> None:
        if not TEXT_PLACES.search(path) or re.search(r"\.(css|svg|html?|js|md|txt|po|lmo|json\.gz|c|h|map|pem|crt|key)$|(^|/)(passwd|shadow|group|services|protocols)$|/licen[cs]e", path, re.I):
            if not re.search(r"\.(txt|conf|cfg|ini|prop)$", path) or "licen" in path.lower():
                return
        for n, row in enumerate(text.splitlines()[:20_000], 1):
            if len(row) > 2000:
                continue
            bare = row.strip()
            if not bare or bare[0] in "#;" or bare.startswith("//"):
                continue
            self.setting(path, n, bare)
        if text.startswith("#!") or CODE.search(path) and not path.endswith(".json"):
            return
        rows = text.splitlines()
        have = {(f.rule, line) for f in self.r.findings if f.path == path for line in (f.line, *(int(p.rpartition(":")[2]) for p in f.also if p[-1:].isdigit()))}
        for rule, level, n in sections.judge(path, text):
            if (rule, n) not in have:
                self.add(rule, level, path, n, rows[n - 1].strip() if n <= len(rows) else "")

    def setting(self, path: str, n: int, row: str) -> None:
        m = SECRET_LINE.search(row) or SECRET_INSIDE.search(row)
        if m and not NOT_SECRET.match(m[3]) and not ABOUT.search(m[1]) and (m[2] or not CODE.search(path)) \
                and not re.search(r"\$\(|`|\bread\b|\bgrep\b|\bsed\b|\bif\b|\[ ", row):
            name, value = m[1], m[3]
            simple = value.lower() in {w.lower() for w in crypt.DEFAULTS if w} or value.lower() in ("admin", "public", "private")
            if value.startswith("$") or crypt.style(value) != "strong" and value.startswith(("!", "*")):
                return
            self.add("default-setting" if simple else "password-in-file", "stop" if simple else "look", path, n,
                     row if simple else row.replace(value, value[:2] + "***"), what=name, word=value if simple else "")
        low = row.lower()
        if re.search(r"passwordauth\w*['\"]?\s*['\"]?(on|yes|1)|permitemptypasswords\s+yes|permitrootlogin\s+yes", low) and "ssh" in path + low or \
                re.search(r"permitemptypasswords\s+yes|permitrootlogin\s+yes", low):
            if "empty" in low or "rootlogin yes" in re.sub(r"\s+", " ", low):
                self.add("ssh-open", "look", path, n, row)
        if re.search(r"(remote_?(management|access|admin|mgt|mgmt)|wan_?(access|admin|telnet|ssh|http|web)|http_wanport|rmgmt)\w*['\"]?\s*[=: ]\s*['\"]?(1|on|yes|true|enabled?)\b", low):
            self.add("open-to-internet", "stop", path, n, row)
        if re.search(r"telnet\w*['\"]?\s*[=: ]\s*['\"]?(1|on|yes|true|enabled?)\b", low):
            self.add("telnet", "stop", path, n, row)
        if re.search(r"\b(acs|cwmp|tr069|tr-069|management_?server)\w*", low) and re.search(r"http://", low):
            self.add("remote-control", "look", path, n, row)
        if re.search(r"(update|upgrade|firmware|fota|ota|repo|src/gz)\w*['\"]?\s*[=: ].*http://", low):
            self.add("unsafe-update", "look", path, n, row)
        if re.search(r"^\s*(option\s+)?check_signature\s*['\"]?\s*['\"]?0|(verify|check)_?(sig\w*|cert\w*)['\"]?\s*[=: ]\s*['\"]?(0|no|off|false)\b", low):
            self.add("unsafe-update", "look", path, n, row)
        if "rtsp" in path.lower() and re.search(r"\bauth\w*\s*[=: ]\s*['\"]?(0|no|off|false|none)\b", low) \
                or re.search(r"\ballow_anonymous\s+true", low):
            self.add("no-login", "stop" if "rtsp" in path.lower() else "look", path, n, row)
        if m := re.fullmatch(r"(admin|root|user|guest|support|administrator):([^:\s$]{1,40})", row):
            known = m[2] in crypt.DEFAULTS
            self.add("default-setting" if known else "password-in-file", "stop" if known else "look", path, n, row if known else f"{m[1]}:***",
                     what=m[1], word=m[2] if known else "")
        if "wireless" in path and (m := re.search(r"^(?:option\s+)?key\s+['\"]?([^'\"\s]{8,63})['\"]?$", row)) and not re.search(r"\bnone\b", low):
            known = m[1] in crypt.DEFAULTS or m[1].isdigit()
            self.add("default-setting" if known else "password-in-file", "stop" if known else "note", path, n, row if known else row.replace(m[1], "***"),
                     what="Wi-Fi", word=m[1] if known else "")
        if re.search(r"rtsp_?auth\w*\s*[=: ]\s*['\"]?(0|no|off|false|none)\b|anonymous_?(enable|access|login|view\w*)\s*[=: ]\s*['\"]?(1|yes|on|true)\b", low):
            self.add("no-login", "stop" if "rtsp" in low else "look", path, n, row)


def inspect(report: Report, data: bytes, budget: Budget) -> None:
    tree = Tree()
    take_apart(data, report, budget, tree)
    look(report, tree)


def look(report: Report, tree: Tree) -> None:
    device = Device(report, tree)
    if not tree.files:
        report.gaps.append(Gap("nothing-opened", report.name))
    device.run()
    if not any(f.kind == "contains" and f.what.startswith("Linux ") for f in report.facts):  # the kernel stayed closed: its label names the version
        for part in report.parts:
            if part.kind == "uimage" and (m := re.search(r"Linux-(\d+\.\d+\.\d+)", part.note)):
                device.program(report.name, f"Linux version {m[1]}".encode())
                break
    for path, entry in tree.files.items():
        if rules.EICAR.encode() in entry.data[:4096]:
            report.add(Finding("eicar", "stop", path, 1))
    report.gaps += tree.gaps
    report.files = {p: len(e.data) or e.size for p, e in tree.files.items()}


__all__ = ["inspect", "look", "looks_like"]
