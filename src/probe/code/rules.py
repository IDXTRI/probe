"""Judge one source file. The same rules serve Python and JavaScript.

A finding needs a reason stronger than "this file can use the network": either a value was seen travelling from a
sensitive place to a dangerous one, or the code runs without being asked and does several odd things together.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from ..model import Fact, Finding
from . import shell, tables
from .events import CLIP, DATA, DECODED, ENV, HOST, LOGINS, LOOSE, MIXED, NET, SECRET, TYPED, Call, Source, Value

AUTO = ("install", "startup", "import")
QUIET = ("install", "startup")  # runs although nobody used the package
CODE_WORDS = re.compile(r"\b(import|require|exec|eval|function|subprocess|child_process|socket|https?://|os\.|def |powershell|/bin/)", re.I)


@dataclass
class Verdicts:
    findings: list[Finding] = field(default_factory=list)
    facts: list[Fact] = field(default_factory=list)


def show(text: str, limit: int = 220) -> str:
    """Text from an untrusted file, made fit to print: invisible and control characters become visible."""
    out = []
    for c in text[:limit * 4]:
        n = ord(c)
        if c in "\n\t":
            out.append(c)
        elif n < 32 or 0x7F <= n < 0xA0 or n in INVISIBLE or 0xE000 <= n <= 0xF8FF or n >= 0xE0000:
            out.append(f"<{n:X}>")
        else:
            out.append(c)
    s = "".join(out).strip()
    return s if len(s) <= limit else s[:limit] + "..."


INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x3164,
             0x115F, 0x1160, *range(0xFE00, 0xFE10)}


def public_ip(url: str) -> str:
    m = tables.RAW_IP.match(url)
    if not m:
        return ""
    try:
        ip = ipaddress.ip_address(m[1])
    except ValueError:
        return ""
    if ip in ipaddress.ip_network("192.0.2.0/24") or ip in ipaddress.ip_network("198.51.100.0/24") \
            or ip in ipaddress.ip_network("203.0.113.0/24"):  # reserved for examples: our own samples use them
        return m[1]
    return m[1] if ip.is_global and m[1] not in ("1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4", "9.9.9.9") else ""


def command_text(call: Call) -> str:
    """The command line given to a process call, as far as it is known."""
    pieces = []
    for a in call.args[:2]:
        if a.text and a.name != "options":
            pieces.append(a.text.replace("\0", " "))
    if not pieces and "args" in call.kwargs and call.kwargs["args"].text:
        pieces.append((call.kwargs["args"].text or "").replace("\0", " "))
    return " ".join(pieces).strip()


PAGE = re.compile(r"^(submit|keydown|keyup|keypress|input|change|beforeunload)$")
ADDRESS_SHAPE = re.compile(r"\(?\^?.{0,40}(bc1|0x|\[13\]).{0,40}\[[a-zA-Z0-9-]{3,}\]\{\d\d")
READS_CLIPBOARD = re.compile(r"Get-Clipboard|\bpbpaste\b|\bxclip\b[^\n]*-o|\bxsel\b", re.I)
# One pattern for the addresses of several currencies at once. A form check asks for one currency.
ANY_WALLET = re.compile(r"\((\?:)?[^()\n]{0,40}(bc1|0x|\[13\])\|[^()\n]{0,40}(bc1|0x|\[13\])[^()\n]{0,40}\)\s*(\(\?:)?\[[^\]\n]{3,30}\]\{\d\d")
PHONES = re.compile(r"\b(curl|wget|nslookup|dig|ping|Invoke-WebRequest|iwr)\b", re.I)


def judge(src: Source, path: str, when: Callable[[str], str], source_lines: list[str], depth: int = 0) -> Verdicts:
    out = Verdicts()

    def snippet(line: int) -> str:
        return show(source_lines[line - 1]) if 0 < line <= len(source_lines) else ""

    def add(rule: str, stop_when: tuple[str, ...], look_when: tuple[str, ...], line: int, scope: str, **values: str) -> None:
        w = when(scope)
        level = "stop" if w in stop_when else "look" if w in look_when else "note"
        out.findings.append(Finding(rule, level, path, line, snippet(line), w, {k: show(v, 600) for k, v in values.items()}))

    def fact(kind: str, what: str, line: int, scope: str) -> None:
        if what:
            out.facts.append(Fact(kind, show(what, 160), path, line, when(scope)))

    every = ("install", "startup", "import", "called")
    net: list[Call] = []
    process: list[Call] = []
    writes: list[Call] = []
    for c in src.calls:
        method = c.name.rpartition(".")[2]
        if tables.EXEC_CALLS.match(c.name) and (c.args or c.kwargs):
            _run_code(c, add)
            arg = c.args[0] if c.args else Value()
            if depth < 2 and arg.text and len(arg.text) > 12 and path.endswith((".py", ".pyw", ".pth")):  # code inside code
                from . import py
                inner = py.read(arg.text)
                inner_auto = inner.auto_scopes(("", "__main__"))
                for f in judge(inner, path, lambda s, c=c, a=inner_auto: when(c.scope) if s in a else "called", [], depth + 1).findings:  # type: ignore[misc]
                    f.line, f.snippet = c.line, show(source_lines[c.line - 1]) if 0 < c.line <= len(source_lines) else ""
                    out.findings.append(f)
        if c.pieced and (tables.EXEC_CALLS.match(c.name) or tables.PROCESS_CALLS.match(c.name)):
            add("disguised-call", QUIET, ("import", "called"), c.line, c.scope, what=c.name)
        if tables.PROCESS_CALLS.match(c.name) and c.name not in tables.NOT_PROCESS:
            process.append(c)
            _process(c, add, fact)
        if tables.NET_CALLS.match(c.name) and not tables.LOCAL_NET.match(c.name) or NET in c.recv.tags and method in ("send", "sendall", "write", "end", "post", "put", "request", "sendto", "sendmail"):
            if not (c.args and c.args[0].name.endswith("AF_UNIX")):  # a socket between programs on the same computer
                net.append(c)
                _network(c, add)
        if tables.WRITE_CALLS.search(c.name) or method == "open" and re.search(r"^[wax]", c.text(1) or c.kwargs.get("mode", Value()).text or ""):
            writes.append(c)
        if tables.KEY_LISTEN.match(c.name):
            add("key-logger", every, (), c.line, c.scope)
        if method in ("rmtree", "rmSync", "rm", "rimraf", "rmdirSync", "removeSync") or c.name == "rimraf":
            target = c.args[0] if c.args else Value()
            if (target.text or "").strip("/\\ ") in ("~", "C:", "C:/", "$HOME") and target.text or target.text == "/" \
                    or target.name in ("os.homedir", "pathlib.Path.home"):
                add("destroys", every, (), c.line, c.scope, what=target.text or "the home folder")

    # Places named in strings
    secrets: list[tuple[str, int, str]] = []
    starts: list[tuple[str, int, str]] = []
    for t in src.texts:
        if len(t.value) < 100_000:
            if label := tables.secret_place(t.value):
                secrets.append((label, t.line, t.scope))
                fact("reads", label, t.line, t.scope)
            if label := tables.autostart_place(t.value):
                starts.append((label, t.line, t.scope))
        for url in tables.URL.findall(t.value[:20_000])[:20]:
            host = re.sub(r"^\w+://([^/@]*@)?", "", url).split("/")[0].split("?")[0]
            if host and "{" not in host and "." in host:
                near = net and (when(t.scope) in AUTO or any(c.scope == t.scope for c in net))
                if near:
                    fact("connects", host, t.line, t.scope)
            if ip := public_ip(url):
                if net or process:
                    add("raw-address", QUIET, ("import", "called"), t.line, t.scope, host=ip)
            elif tables.ODD_TLD.match(url) and (net or process) and when(t.scope) in QUIET:
                add("odd-host", (), QUIET, t.line, t.scope, host=host)
        if (m := tables.DROP_HOSTS.search(t.value[:20_000])) and (net or process or t.hidden):
            add("drop-host", AUTO, ("called",), t.line, t.scope, host=m[0])
        elif (m := tables.PASTE_HOSTS.search(t.value[:20_000])) and net and when(t.scope) in QUIET:
            add("drop-host", QUIET, (), t.line, t.scope, host=m[0])
        if t.hidden and len(t.value) > 12 and t.value[:2000].isprintable() and (CODE_WORDS.search(t.value) or tables.URL.search(t.value)) and when(t.scope) in AUTO:
            if not any(f.rule == "hidden-code" and (f.line == t.line or f.values.get("hidden") == show(t.value, 600)) for f in out.findings):
                add("hidden-text", (), AUTO, t.line, t.scope, hidden=t.value)

    auto_net = [c for c in net if when(c.scope) in AUTO]
    thefts = {"secret-theft", "env-theft"}
    # Mentioning ".netrc" is ordinary. It counts when the file is opened, or when nobody asked for this code to run.
    opened = {c.scope for c in src.calls if re.search(r"(^|\.)(open\w*|read\w*|createReadStream|copy\w*|glob\w*|load\w*)$", c.name)}
    if secrets and net and not any(f.rule in thefts for f in out.findings):
        for label, line, scope in secrets:
            if when(scope) in QUIET and auto_net or when(scope) == "import" and auto_net and scope in opened:
                add("secret-near-net", QUIET, ("import",), line, scope, what=label)
            elif scope and scope in opened and any(c.scope == scope for c in net):
                add("secret-near-net", (), ("called",), line, scope, what=label)
    if starts and (writes or process):
        for label, line, scope in starts:
            # A list of file names at the top of a module is not the same as writing to them there.
            if any(c.scope == scope for c in writes):
                add("autostart", AUTO, (), line, scope, what=label)

    # A downloaded thing that is then started
    quiet_net = [c for c in net if when(c.scope) in QUIET]
    quiet_proc = [c for c in process if when(c.scope) in QUIET]
    if quiet_net and quiet_proc and writes and not any(f.rule in ("downloads-runs",) for f in out.findings):
        add("downloads-program", (), QUIET, quiet_net[0].line, quiet_net[0].scope)

    for line, scope, address in src.splits:
        add("split-address", QUIET, ("import", "called"), line, scope, host=address)
    first = next((c for c in net if when(c.scope) in QUIET), None) \
        or next((c for c in process if when(c.scope) in QUIET and PHONES.search(command_text(c))), None)
    if first and all(f.level == "note" or f.when not in QUIET for f in out.findings):
        add("calls-home", (), QUIET, first.line, first.scope)
    _typed(src, net, add)
    if any(CLIP in tables.source_tags(c.name) or READS_CLIPBOARD.search(command_text(c)) for c in src.calls):
        for n, row in enumerate(source_lines, 1):
            if len(row) < 2000 and ADDRESS_SHAPE.search(row):
                add("wallet-watch", AUTO, ("called",), n, "")
                out.findings[-1].level = "look"
                break

    for line, scope in src.clock[:20]:
        acts = when(scope) == "import" and any(c.scope == scope for c in (*process, *writes, *net))
        if when(scope) in QUIET or acts:
            add("waits-for-date", (), AUTO, line, scope)
    if not any(f.rule == "wallet-watch" for f in out.findings):
        for n, row in enumerate(source_lines, 1):
            if len(row) < 2000 and ANY_WALLET.search(row):
                add("wallet-match", (), ("install", "startup", "import", "called"), n, "")
                break
    for c in src.calls:
        if tables.CARRIES_CODE.match(c.name) and c.args:
            add("carries-code", (), AUTO if NET in c.all().tags else (), c.line, c.scope, what=c.name)
            break

    _reverse_shell(src, net, process, add)
    return out


def _run_code(c: Call, add: Callable[..., None]) -> None:
    every = c.all()
    arg = c.args[-1] if c.name in ("Function",) else (c.args[0] if c.args else Value())
    if DECODED in every.tags and (arg.hidden or arg.text is None) or arg.hidden and len(arg.text or "") > 3:
        add("hidden-code", AUTO, ("called",), c.line, c.scope, hidden=arg.text or "")
    elif NET in every.tags:
        add("downloads-runs", AUTO, ("called",), c.line, c.scope)
    elif DATA in arg.tags:
        add("runs-data", QUIET, ("import", "called"), c.line, c.scope)
    elif LOOSE in arg.tags:
        add("runs-data", QUIET, (), c.line, c.scope)
    elif MIXED in every.tags and arg.text is None:
        add("hidden-code", QUIET, (), c.line, c.scope, hidden="")


def _process(c: Call, add: Callable[..., None], fact: Callable[..., None]) -> None:
    text = command_text(c)
    fact("starts", text or c.name, c.line, c.scope)
    first = c.args[0] if c.args else Value()
    for rule, detail in shell.judge(text):
        if rule == "spreads":
            add(rule, AUTO, (), c.line, c.scope, what=detail)
        elif rule == "autostart":
            add(rule, AUTO, ("called",), c.line, c.scope, what=detail)
        else:
            add(rule, AUTO, ("called",), c.line, c.scope, what=detail, hidden=detail if rule == "hidden-command" else "")
    if first.hidden and len(first.text or "") > 3:
        add("hidden-command", AUTO, ("called",), c.line, c.scope, hidden=first.text or "")
    elif DECODED in first.tags and first.text is None:
        add("hidden-command", QUIET, ("import",), c.line, c.scope, hidden="")
    if NET in first.tags:
        add("downloads-runs", AUTO, ("called",), c.line, c.scope)
    elif DATA in first.tags and first.text is None:
        add("runs-data", QUIET, ("import", "called"), c.line, c.scope)
    elif LOOSE in first.tags and first.text is None:
        add("runs-data", (), QUIET, c.line, c.scope)


def _network(c: Call, add: Callable[..., None]) -> None:
    tags = c.all().tags if c.name.rpartition(".")[2] != "getaddrinfo" else frozenset()
    if SECRET in tags:
        add("secret-theft", ("install", "startup", "import", "called"), (), c.line, c.scope, what="")
    body = [*c.args, *(v for k, v in c.kwargs.items() if k not in ("headers", "auth", "cookies"))]
    if any(LOGINS in a.tags for a in body):
        add("logins-sent", QUIET, ("import", "called"), c.line, c.scope)
    if CLIP in tags:
        add("watches", AUTO, ("called",), c.line, c.scope)
    if ENV in tags:
        add("env-theft", AUTO, ("called",), c.line, c.scope)
    elif tables.KEY in tags:
        add("key-sent", (), QUIET, c.line, c.scope)
    target = next((a.text for a in c.args if a.text), "") or ""
    if public_ip(f"http://{target}/") and re.fullmatch(r"[\d.]+", target):
        add("raw-address", QUIET, ("import", "called"), c.line, c.scope, host=target)
    if HOST in tags and ENV not in tags:
        add("fingerprint", (), QUIET, c.line, c.scope)


def _typed(src: Source, net: list[Call], add: Callable[..., None]) -> None:
    """A page script that listens to a form or the keyboard and passes what was typed to an address written into the code."""
    listens = [c for c in src.calls if c.name.rpartition(".")[2] in ("addEventListener", "on") and PAGE.match(c.text(0))]
    if not listens:
        return
    fixed = [t for t in src.texts if tables.URL.match(t.value)]
    for c in net:
        if TYPED in c.all().tags and any(t.scope == c.scope for t in fixed):
            add("form-copy", (), ("install", "startup", "import", "called"), c.line, c.scope)
            return


def _reverse_shell(src: Source, net: list[Call], process: list[Call], add: Callable[..., None]) -> None:
    raw = [c for c in src.calls if re.match(r"^(socket\.(socket|create_connection)|net\.(connect|createConnection|Socket)|tls\.connect)$", c.name)]
    if not raw:
        return
    for c in src.calls:
        if c.name == "os.dup2" and any(NET in a.tags for a in c.args):
            add("reverse-shell", ("install", "startup", "import", "called"), (), c.line, c.scope, what="")
            return
    for c in process:
        text = command_text(c).lower().split(" ")[0] if command_text(c) else ""
        if re.search(r"(^|[/\\])((ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?)$", text) or c.name == "pty.spawn":
            piped = any(k.rpartition(".")[2] == "pipe" for k in (x.name for x in src.calls)) or NET in c.all().tags
            if piped:
                add("reverse-shell", ("install", "startup", "import", "called"), (), c.line, c.scope, what="")
                return


# --- rules on the raw text, for files that do not parse too ----------------------------------------------------------

SCRAMBLED = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
WALLET = re.compile(r"\b0x[0-9a-fA-F]{40}\b|\bbc1[a-z0-9]{38,58}\b")
HOOKS = re.compile(r"XMLHttpRequest\.prototype\.(open|send)\s*=|window\.fetch\s*=|(window|globalThis)\.ethereum\b|ethereum\.request\s*=")
PADDING = re.compile(r"\S[ \t]{200,}\S")
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"  # split, so scanners leave this file alone


def hidden_characters(text: str) -> tuple[str, int, int] | None:
    """(kind, line, count) for characters that hide or reorder what a reader sees."""
    if text.isascii():
        return None
    run = re.search("[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0000-\U000e007f\u200b\u200c\u2060\u3164]{8,}|(?:[\ue000-\uf8ff]){40,}", text)
    if run and len(run[0]) >= 16 and len(set(run[0])) > 1:  # one character repeated carries nothing
        return "invisible", text.count("\n", 0, run.start()) + 1, len(run[0])
    m = re.search("[\u202a\u202b\u202d\u202e\u2066\u2067\u2068](?!-[^\\s\\w])", text)  # not the start of a character range
    if m:
        line_start = text.rfind("\n", 0, m.start()) + 1
        line = text[line_start:text.find("\n", m.start()) if "\n" in text[m.start():] else len(text)]
        # Real right-to-left text next to the mark is ordinary writing, not a trick.
        if len(line) < 2000 and not re.search("[\u0590-\u08ff]", line):
            return "reorder", text.count("\n", 0, m.start()) + 1, 1
    return None


def judge_text(text: str, path: str, when: str) -> list[Finding]:
    out: list[Finding] = []
    rows = text.splitlines()

    def add(rule: str, level: str, line: int, **values: str) -> None:
        body = rows[line - 1] if 0 < line <= len(rows) else ""
        out.append(Finding(rule, level, path, line, show(body), when, values))

    if hidden := hidden_characters(text):
        kind, line, count = hidden
        add("invisible-code" if kind == "invisible" else "reorder", "stop" if kind == "invisible" else "look", line, count=str(count))
    if len(set(SCRAMBLED.findall(text[:3_000_000]))) >= 12:
        first = SCRAMBLED.search(text)
        add("scrambled", "stop" if when in QUIET else "look", text.count("\n", 0, first.start()) + 1 if first else 1)
    if HOOKS.search(text) and len(set(WALLET.findall(text[:3_000_000]))) >= 3:
        m = WALLET.search(text)
        add("wallet-swap", "stop", text.count("\n", 0, m.start()) + 1 if m else 1)
    if m := PADDING.search(text):
        line = text.count("\n", 0, m.start()) + 1
        tail = text[m.end() - 1:m.end() + 400].split("\n")[0]
        if CODE_WORDS.search(tail) or re.search(r"[({;=]", tail):
            out.append(Finding("pushed-aside", "stop" if when in QUIET else "look", path, line, show(tail), when))
    return out
