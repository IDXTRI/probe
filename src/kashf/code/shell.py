"""Commands: install scripts, shell files, and command lines that code hands to the system."""
from __future__ import annotations

import base64
import binascii
import contextlib
import re

from .tables import autostart_place, secret_place

RUNNER = r"(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k)?sh\b|(?:/\S*/)?(?:python[23]?|node|perl|ruby|bun)\b"
RULES: list[tuple[str, re.Pattern[str]]] = [(rule, re.compile(p, re.I)) for rule, p in [
    ("pipe-to-shell", rf"\b(curl|wget|fetch)\b[^\n;&]*\|\s*(?:{RUNNER})"),
    ("pipe-to-shell", rf"(?:{RUNNER})\s+(-c\s+)?[\"']?(<\(|\$\(|`)\s*(curl|wget)\b"),
    ("pipe-to-shell", r"\b(curl|wget)\b[^\n]*(-o|-O|>)\s*\S+[^\n]*(&&|;)\s*(chmod\s+\S+\s+\S+|(ba)?sh\s+\S+|\./\S+|start\s)"),
    ("pipe-to-shell", r"\b(iex|invoke-expression)\b.*(downloadstring|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod)"
                      r"|(downloadstring|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod)[^\n]*\|\s*(iex|invoke-expression)"
                      r"|\b(mshta|regsvr32)\b[^\n]*https?://|\bcertutil\b[^\n]*-urlcache|\bbitsadmin\b[^\n]*/transfer"),
    ("hidden-command", r"\bpowershell(\.exe)?\b[^\n]*\s-e(nc?|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}|\bpwsh\b[^\n]*\s-e(nc)?\s+[A-Za-z0-9+/=]{16,}"),
    ("hidden-command", rf"\bbase64\s+(-d|-D|--decode)\b[^\n]*\|\s*(?:{RUNNER})|\bxxd\s+-r[^\n]*\|\s*(?:{RUNNER})"),
    ("reverse-shell", r"/dev/(tcp|udp)/\S+|\bn(c|cat)\b[^\n]*\s-\w*[ec]\w*\s+\S*(sh|cmd)|\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:"),
    ("spreads", r"\bnpm\s+(publish|token\s+(list|create)|access\s)|\btwine\s+upload\b|\bpnpm\s+publish\b|\byarn\s+(npm\s+)?publish\b"),
    ("secret-hunt", r"\b(trufflehog|gitleaks)\b[^\n]*\b(filesystem|detect|dir)\b"),
    ("destroys", r"\brm\s+(-\w+\s+)*-\w*[rR]\w*\s+(-\w+\s+)*(--no-preserve-root\s+)?[\"']?(/|~|\$HOME|\$\{HOME\})(/?\*)?[\"']?(\s|$|;|&)"
                 r"|\bmkfs\.\w+\s+/dev/|\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd|disk)|\b(rd|rmdir|del)\b(\s+/[sq])+\s+[\"']?(%userprofile%|c:\\)"),
]]
SENDS = re.compile(r"\b(curl|wget|nc|ncat|invoke-webrequest|iwr)\b", re.I)
WHOLE_ENV = re.compile(r"\$\(\s*(env|printenv|set)\b|`\s*(env|printenv)\b|\b(env|printenv)\s*\|", re.I)
WHO = re.compile(r"\$\(\s*(whoami|hostname|id|uname)\b|`\s*(whoami|hostname|id)\b|\b(whoami|hostname)\s*\|", re.I)
ENCODED = re.compile(r"\s-e(?:nc?|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", re.I)


def judge(command: str) -> list[tuple[str, str]]:
    """(rule, extra detail) for one command line."""
    command = re.sub(r"\\\r?\n", " ", command)
    if len(command) > 200_000:
        command = command[:200_000]
    found: dict[str, str] = {}
    for rule, pattern in RULES:
        if rule not in found and (m := pattern.search(command)):
            found[rule] = m[0]
    if "hidden-command" in found and (m := ENCODED.search(command)):
        with contextlib.suppress(binascii.Error, ValueError):
            found["hidden-command"] = base64.b64decode(m[1] + "=" * (-len(m[1]) % 4)).decode("utf-16-le", "replace")
    if SENDS.search(command):
        for word in re.split(r"[\s\"'@=()<>|;]+", command):
            if label := secret_place(word):
                found["secret-theft"] = label
        if WHOLE_ENV.search(command):
            found["env-theft"] = command
        elif WHO.search(command):
            found["fingerprint"] = command
    if re.search(r">>|\btee\b|\bcrontab\b|\bschtasks\b|\breg(\.exe)?\s+add\b|\bcp\b", command, re.I):
        for word in [command, *re.split(r"[\s\"'()<>|;]+", command)]:
            if label := autostart_place(word):
                found["autostart"] = label
                break
    return list(found.items())


def lines(text: str) -> list[tuple[int, str]]:
    """A script as (line number, command), with continued lines joined and comments dropped."""
    out: list[tuple[int, str]] = []
    held, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not held:
            start = n
            if not line or line.startswith("#"):
                continue
        if line.endswith("\\"):
            held += line[:-1] + " "
            continue
        out.append((start, held + line))
        held = ""
    if held:
        out.append((start, held))
    return out
