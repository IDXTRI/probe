"""Check a stored password against a short list of factory defaults.

This is not a password cracker: it tries only the words every router owner already finds in a manual or on a sticker,
to answer one question: would a stranger's first guess work? The three formats are written from their public descriptions
(md5crypt from FreeBSD, sha256crypt and sha512crypt from Ulrich Drepper's text) and tested against openssl.
"""
from __future__ import annotations

import hashlib
import re

DEFAULTS = ["", "admin", "root", "password", "1234", "12345", "123456", "12345678", "123456789", "admin123", "admin1234", "user", "guest",
            "default", "toor", "pass", "support", "service", "ubnt", "camera", "ipcam", "888888", "666666", "54321", "111111", "000000",
            "0000", "1111", "4321", "changeme", "public", "private", "supervisor", "system", "tech", "test", "Admin", "Password",
            "administrator", "linux", "router", "zte", "realtek", "dreambox", "openelec", "raspberry", "root123", "qwerty", "abc123"]
ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b64(*groups: tuple[int, int]) -> str:
    out = ""
    for value, n in groups:
        for _ in range(n):
            out += ALPHABET[value & 63]
            value >>= 6
    return out


def md5crypt(password: str, salt: str, magic: str = "$1$") -> str:
    pw, s, m = password.encode(), salt[:8].encode(), magic.encode()
    alt = hashlib.md5(pw + s + pw).digest()
    ctx = pw + m + s
    left = len(pw)
    while left > 0:
        ctx += alt[:min(16, left)]
        left -= 16
    n = len(pw)
    while n:
        ctx += b"\0" if n & 1 else pw[:1]
        n >>= 1
    d = hashlib.md5(ctx).digest()
    for i in range(1000):
        step = pw if i & 1 else d
        step += (s if i % 3 else b"") + (pw if i % 7 else b"") + (d if i & 1 else pw)
        d = hashlib.md5(step).digest()
    order = [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)]
    return _b64(*((d[a] << 16 | d[b] << 8 | d[c], 4) for a, b, c in order), (d[11], 2))


def shacrypt(password: str, salt: str, bits: int, rounds: int = 5000) -> str:
    new = hashlib.sha256 if bits == 256 else hashlib.sha512
    size = bits // 8
    pw, s = password.encode(), salt[:16].encode()

    def stretch(d: bytes, n: int) -> bytes:
        return (d * (n // size + 1))[:n]

    b = new(pw + s + pw).digest()
    ctx = pw + s + stretch(b, len(pw))
    n = len(pw)
    while n:
        ctx += b if n & 1 else pw
        n >>= 1
    a = new(ctx).digest()
    p = stretch(new(pw * len(pw)).digest(), len(pw))
    q = stretch(new(s * (16 + a[0])).digest(), len(s))
    for i in range(rounds):
        step = p if i & 1 else a
        step += (q if i % 3 else b"") + (p if i % 7 else b"") + (a if i & 1 else p)
        a = new(step).digest()
    if bits == 256:
        x, y, z = 0, 10, 20
        out = ""
        for _ in range(10):
            out += _b64((a[x] << 16 | a[y] << 8 | a[z], 4))
            x, y, z = z + 1, x + 1, y + 1
        return out + _b64((a[31] << 8 | a[30], 3))
    out = ""
    x, y, z = 0, 21, 42
    for _ in range(21):
        out += _b64((a[x] << 16 | a[y] << 8 | a[z], 4))
        x, y, z = y + 1, z + 1, x + 1
    return out + _b64((a[63], 2))


def guess(stored: str) -> str | None:
    """The default password that opens this entry, or None. "" means an empty password."""
    if stored == "":
        return ""
    m = re.fullmatch(r"\$(1|apr1|5|6)\$(?:rounds=(\d{1,9})\$)?([^$]{0,16})\$([./0-9A-Za-z]+)", stored)
    if not m:
        return None
    kind, rounds, salt, want = m[1], int(m[2] or 5000), m[3], m[4]
    if rounds > 20_000:  # a hostile file could ask for hours of work
        return None
    for word in DEFAULTS:
        got = md5crypt(word, salt, f"${kind}$") if kind in ("1", "apr1") else shacrypt(word, salt, 256 if kind == "5" else 512, rounds)
        if got == want:
            return word
    return None


def style(stored: str) -> str:
    """strong, old, des or locked"""
    if stored.startswith(("!", "*")) or stored in ("x", "*LK*", "NP"):
        return "locked"
    if re.fullmatch(r"[./0-9A-Za-z]{13}", stored):
        return "des"
    return "old" if stored.startswith("$1$") else "strong"
