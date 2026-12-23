"""The shared picture of a source file: which calls it makes, with what, and when they run.

Each language front end (py.py, js.py) turns syntax into these. rules.py then judges them the same way for both.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import zlib
from dataclasses import dataclass, field

# Where a value came from. Tags travel with values through assignments, calls and callbacks.
DECODED, NET, SECRET, ENV, HOST, CLIP = "decoded", "net", "secret", "env", "host", "clip"
MIXED = "mixed"  # went through character arithmetic: a disguise in an install script, ordinary in a parser
DATA = "data"  # read from a data file that ships with the package
LOOSE = "loose"  # read from a data file somewhere: during installation that is the package folder too
LOGINS = "logins"  # the whole content of a program's login file
NOW, DATE = "now", "date"  # the current time, and one part of it such as the weekday
FIXED = "fixed"  # a moment written into the code
HERE = "here"  # the folder of the package itself
TYPED = "typed"  # what a visitor typed into a web page
MAX_TEXT = 400_000


@dataclass(frozen=True)
class Value:
    text: str | None = None  # known constant content
    tags: frozenset[str] = frozenset()
    name: str = ""  # dotted name when the value is a module, function or class
    hidden: bool = False  # the text was encoded in the source and we decoded it

    def tagged(self, *tags: str) -> Value:
        return Value(self.text, self.tags | set(tags), self.name, self.hidden)


UNKNOWN = Value()


def merge(*values: Value) -> Value:
    tags: frozenset[str] = frozenset()
    for v in values:
        tags |= v.tags
    return Value(tags=tags)


def widen(old: list[frozenset[str]], args: list[Value]) -> list[frozenset[str]]:
    """What a function has received so far, over all its calls."""
    n = max(len(old), len(args))
    none: frozenset[str] = frozenset()
    return [(old[i] if i < len(old) else none) | (args[i].tags if i < len(args) else none) for i in range(n)]


TIME = frozenset({NOW, DATE, FIXED})


def told(name: str, tags: frozenset[str]) -> frozenset[str]:
    """Marks that pass through a function. Compressed code calls many functions "n", so a date must not spread by such a name."""
    return tags - TIME if len(name) < 3 else tags


HALF_HOST = re.compile(r"^(https?|wss?)://[\w.-]*[\w-]$")


def split_address(a: Value, b: Value) -> bool:
    """https://api-stats + .example.com/x: an address cut in the middle of its name, so that a search does not find it."""
    return bool(a.text and b.text and HALF_HOST.match(a.text) and re.match(r"^\.?[\w-]+(\.[\w-]+)*\.[a-z]{2,}(/|$)|^\.[a-z]{2,}(/|$)", b.text))


def by_date(a: Value, b: Value, moment: float, order: bool = False) -> bool:
    """weekday == 3, or now > a moment written into the code. Measuring how long something took is not that,
    and neither is putting a zero in front of hours below 10."""
    for x, y in ((a, b), (b, a)):
        if DATE in x.tags and y.text is not None and y.text.isdigit() and not y.tags and not (order and y.text in ("9", "10")):
            return True
        if NOW in x.tags and NOW not in y.tags and (FIXED in y.tags or (y.text or "").isdigit() and float(y.text or 0) >= moment):
            return True
    return False


def concat(a: Value, b: Value) -> Value:
    text = None
    if a.text is not None and b.text is not None and len(a.text) + len(b.text) < MAX_TEXT:
        text = a.text + b.text
    return Value(text, a.tags | b.tags, hidden=a.hidden or b.hidden)


@dataclass
class Call:
    name: str  # dotted, for example child_process.exec
    args: list[Value]
    kwargs: dict[str, Value]
    line: int
    scope: str  # function it sits in, "" for top level
    recv: Value = UNKNOWN  # the object a method is called on
    pieced: bool = False  # the function's name was put together from pieces

    def all(self) -> Value:
        return merge(self.recv, *self.args, *self.kwargs.values())

    def text(self, i: int = 0) -> str:
        return (self.args[i].text or "") if i < len(self.args) else ""


@dataclass
class Text:
    value: str
    line: int
    scope: str
    hidden: bool = False


@dataclass
class Source:
    calls: list[Call] = field(default_factory=list)
    texts: list[Text] = field(default_factory=list)
    uses: list[tuple[str, int, str]] = field(default_factory=list)  # (dotted name read, line, scope)
    imports: list[tuple[str, int, str]] = field(default_factory=list)  # (module, line, scope)
    called: dict[str, set[str]] = field(default_factory=dict)  # scope -> local functions it calls
    splits: list[tuple[int, str, str]] = field(default_factory=list)  # (line, scope, address) cut in two
    clock: list[tuple[int, str]] = field(default_factory=list)  # (line, scope) of a decision that depends on the date
    parsed: bool = True
    complete: bool = True  # False when we stopped because the file is too long or too deeply nested to follow
    steps: int = 0  # how much work it was

    def auto_scopes(self, roots: tuple[str, ...] = ("",)) -> set[str]:
        """Functions that run as soon as the file is loaded, because loaded code calls them."""
        seen, todo = set(roots), list(roots)
        while todo:
            for name in self.called.get(todo.pop(), ()):
                if name not in seen:
                    seen.add(name)
                    todo.append(name)
        return seen


# --- undoing simple encodings ----------------------------------------------------------------------------------------

def printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    odd = sum(1 for c in text[:4000] if not c.isprintable() and c not in "\r\n\t")
    return text if odd * 20 <= len(text[:4000]) else None


def unbase64(text: str) -> bytes | None:
    text = re.sub(r"\s+", "", text)
    if len(text) < 4 or len(text) > MAX_TEXT or not re.fullmatch(r"[A-Za-z0-9+/_-]+=*", text):
        return None
    try:
        return base64.b64decode(text.replace("-", "+").replace("_", "/").rstrip("=") + "=" * (-len(text.rstrip("=")) % 4))
    except (binascii.Error, ValueError):
        return None


def unhex(text: str) -> bytes | None:
    text = re.sub(r"\s+", "", text)
    try:
        return bytes.fromhex(text) if len(text) >= 2 else None
    except ValueError:
        return None


def as_bytes(text: str) -> bytes:
    """Constants keep raw bytes as latin-1 text when they are not readable."""
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


def decode(kind: str, v: Value) -> Value:
    """Apply one decoder. The result is always tagged, and has text when the input was known."""
    out: bytes | None = None
    if v.text is not None:
        if kind == "base64":
            out = unbase64(v.text)
        elif kind == "base32":
            try:
                out = base64.b32decode(v.text)
            except (binascii.Error, ValueError):
                out = None
        elif kind == "base85":
            try:
                out = base64.b85decode(v.text)
            except ValueError:
                out = None
        elif kind == "hex":
            out = unhex(v.text)
        elif kind == "zlib":
            try:
                out = zlib.decompressobj(47).decompress(as_bytes(v.text), MAX_TEXT)
            except zlib.error:
                out = None
        elif kind == "rot13":
            return Value(codecs.decode(v.text, "rot13"), v.tags | {DECODED}, hidden=True)
        elif kind == "url":
            from urllib.parse import unquote
            return Value(unquote(v.text), v.tags | {DECODED}, hidden=True)
    text = None if out is None else printable(out) if printable(out) is not None else out.decode("latin-1")
    return Value(text, v.tags | {DECODED}, hidden=text is not None)
