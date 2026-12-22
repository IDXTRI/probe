"""Open archives in memory. Nothing is ever written to disk, so nothing can land outside a folder.

Every reader works against one shared Budget, so a small file that unpacks to something enormous stops early.
"""
from __future__ import annotations

import bz2
import io
import lzma
import posixpath
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import IO, Any

from .model import Entry, Gap

MB = 1024 * 1024


class TooBig(Exception):
    """The budget ran out."""


@dataclass
class Budget:
    total: int = 768 * MB  # everything unpacked, all layers together
    file: int = 96 * MB  # one file
    entries: int = 60_000
    depth: int = 6  # archives inside archives
    used: int = 0
    seen: int = 0

    def take(self, n: int) -> None:
        self.used += n
        if self.used > self.total:
            raise TooBig("total size")

    def count(self) -> None:
        self.seen += 1
        if self.seen > self.entries:
            raise TooBig("number of files")


@dataclass
class Tree:
    """The files found inside something, by cleaned path."""
    files: dict[str, Entry] = field(default_factory=dict)
    escapes: list[tuple[str, str]] = field(default_factory=list)  # (name as written, why)
    gaps: list[Gap] = field(default_factory=list)

    def put(self, name: str, entry: Entry) -> None:
        path, why = clean(name)
        if why:
            self.escapes.append((name, why))
        if not path:
            return
        if path in self.files and self.files[path].data != entry.data:
            # Two entries with one name: tools disagree about which wins, so keep both visible.
            n = 2
            while f"{path}#{n}" in self.files:
                n += 1
            path = f"{path}#{n}"
        self.files[path] = entry


def clean(name: str) -> tuple[str, str]:
    """A path that stays inside, and the reason if the original did not."""
    name = name.replace("\\", "/").replace("\0", "")
    why = ""
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        why = "absolute"
    depth = 0
    for piece in name.split("/"):
        if piece == "..":
            depth -= 1
            if depth < 0:
                why = "parent"
        elif piece not in ("", "."):
            depth += 1
    name = re.sub(r"^[A-Za-z]:", "", name)
    parts = [p for p in posixpath.normpath("/" + name).split("/") if p not in ("", ".", "..")]
    return "/".join(parts), why


def link_escapes(path: str, target: str) -> bool:
    if target.startswith("/") or re.match(r"^[A-Za-z]:", target):
        return True
    depth = path.count("/")
    for piece in target.replace("\\", "/").split("/"):
        depth += -1 if piece == ".." else 0 if piece in ("", ".") else 1
        if depth < 0:
            return True
    return False


def drain(src: IO[bytes], limit: int, budget: Budget) -> bytes:
    """Read at most limit bytes and charge them. Raises TooBig when there is more."""
    out = bytearray()
    while chunk := src.read(min(MB, limit + 1 - len(out))):
        budget.take(len(chunk))
        out += chunk
        if len(out) > limit:
            raise TooBig("one file")
    return bytes(out)


# --- one compressed stream -------------------------------------------------------------------------------------------

def inflate(data: bytes, budget: Budget, wbits: int = 47) -> tuple[bytes, int]:
    """zlib or gzip. Returns the content and how many input bytes were used."""
    d = zlib.decompressobj(wbits)
    out, feed = bytearray(), data
    while not d.eof:
        chunk = d.decompress(feed, MB)
        feed = d.unconsumed_tail
        if not chunk and not feed:
            break
        budget.take(len(chunk))
        out += chunk
    if not d.eof:
        raise zlib.error("cut short")
    return bytes(out), len(data) - len(d.unused_data)


def unlzma(data: bytes, budget: Budget) -> tuple[bytes, int]:
    """xz or the old lzma format."""
    d = lzma.LZMADecompressor(memlimit=512 * MB)
    return _pull(d, data, budget), len(data) - len(d.unused_data)


def unbz2(data: bytes, budget: Budget) -> tuple[bytes, int]:
    d = bz2.BZ2Decompressor()
    return _pull(d, data, budget), len(data) - len(d.unused_data)


def _pull(d: Any, data: bytes, budget: Budget) -> bytes:
    """bz2 and lzma keep their own input buffer, so they are fed once and then drained."""
    out = bytearray()
    feed = data
    while not d.eof:
        chunk = d.decompress(feed, MB)
        feed = b""
        budget.take(len(chunk))
        out += chunk
        if not chunk and d.needs_input:
            break
    return bytes(out)


STREAMS: list[tuple[bytes, str, Callable[[bytes, Budget], tuple[bytes, int]]]] = [
    (b"\x1f\x8b\x08", "gzip", inflate),
    (b"\xfd7zXZ\0", "xz", unlzma),
    (b"BZh", "bzip2", unbz2),
    (b"\x5d\x00\x00", "lzma", unlzma),
]
STREAM_ERRORS = (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, MemoryError)


def open_stream(data: bytes, budget: Budget, known: str = "") -> tuple[str, bytes, int] | None:
    """"known" is the packing that a header around the data names, for data whose first bytes do not show it."""
    for magic, name, reader in STREAMS:
        if data.startswith(magic) or name == known:
            try:
                out, used = reader(data, budget)
            except STREAM_ERRORS:
                return None
            return (name, out, used) if out else None
    return None


# --- archives --------------------------------------------------------------------------------------------------------

def is_tar(data: bytes) -> bool:
    return len(data) > 512 and data[257:262] == b"ustar"


def read_tar(data: bytes, budget: Budget) -> Tree:
    tree = Tree()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for m in tar:
                budget.count()
                if m.isdir():
                    if clean(m.name)[1]:
                        tree.escapes.append((m.name, clean(m.name)[1]))
                    continue
                if m.issym() or m.islnk():
                    target = m.linkname
                    if (link_escapes(clean(m.name)[0], target) if m.issym() else bool(clean(target)[1])):
                        tree.escapes.append((f"{m.name} -> {target}", "link"))
                    tree.put(m.name, Entry(b"", m.mode, target))
                    continue
                if not m.isreg():
                    tree.put(m.name, Entry(b"", m.mode))
                    continue
                src = tar.extractfile(m)
                if m.size > budget.file or src is None:
                    tree.put(m.name, Entry(b"", m.mode, size=m.size))
                    tree.gaps.append(Gap("too-big", m.name))
                    continue
                tree.put(m.name, Entry(drain(src, budget.file, budget), m.mode))
    except (tarfile.TarError, EOFError, ValueError, OverflowError) as e:
        tree.gaps.append(Gap("damaged", "", str(e)))
    return tree


def read_zip(data: bytes, budget: Budget) -> Tree:
    tree = Tree()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                budget.count()
                name = info.orig_filename
                if info.is_dir():
                    if clean(name)[1]:
                        tree.escapes.append((name, clean(name)[1]))
                    continue
                mode = info.external_attr >> 16
                if info.flag_bits & 1:
                    tree.put(name, Entry(b"", mode, size=info.file_size))
                    tree.gaps.append(Gap("password", name))
                    continue
                try:
                    with z.open(info) as src:
                        body = drain(src, budget.file, budget)
                except TooBig as e:
                    if str(e) != "one file":
                        raise
                    tree.put(name, Entry(b"", mode, size=info.file_size))
                    tree.gaps.append(Gap("too-big", name))
                    continue
                except (zipfile.BadZipFile, NotImplementedError, *STREAM_ERRORS) as e:
                    tree.put(name, Entry(b"", mode, size=info.file_size))
                    tree.gaps.append(Gap("damaged", name, str(e)))
                    continue
                if stat.S_ISLNK(mode):
                    target = body.decode("utf-8", "replace")
                    if link_escapes(clean(name)[0], target):
                        tree.escapes.append((f"{name} -> {target}", "link"))
                    tree.put(name, Entry(b"", mode, target))
                else:
                    tree.put(name, Entry(body, mode or 0o644))
    except (zipfile.BadZipFile, ValueError, struct.error, NotImplementedError) as e:
        tree.gaps.append(Gap("damaged", "", str(e)))
    return tree


def read_cpio(data: bytes, budget: Budget) -> tuple[Tree, int]:
    """The "newc" format, used for the first file system of many Linux devices."""
    tree, pos = Tree(), 0
    while data[pos:pos + 6] in (b"070701", b"070702"):
        try:
            f = [int(data[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
        except ValueError:
            break
        mode, size, name_len = f[1], f[6], f[11]
        start = pos + 110
        name = data[start:start + name_len - 1].decode("utf-8", "replace")
        body_at = (start + name_len + 3) & ~3
        end = body_at + size
        if name_len == 0 or end > len(data):
            tree.gaps.append(Gap("damaged", name))
            break
        pos = (end + 3) & ~3
        if name == "TRAILER!!!":
            break
        budget.count()
        kind = stat.S_IFMT(mode & 0xFFFF)
        if kind == stat.S_IFLNK:
            tree.put(name, Entry(b"", mode & 0o7777, data[body_at:end].decode("utf-8", "replace")))
        elif kind == stat.S_IFREG:
            if size > budget.file:
                tree.put(name, Entry(b"", mode & 0o7777, size=size))
                tree.gaps.append(Gap("too-big", name))
            else:
                budget.take(size)
                tree.put(name, Entry(data[body_at:end], mode & 0o7777))
    return tree, pos


def open_archive(data: bytes, budget: Budget) -> Tree | None:
    """tar (plain or compressed) and zip. None when it is neither."""
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return read_zip(data, budget)
    if is_tar(data):
        return read_tar(data, budget)
    stream = open_stream(data, budget)
    if stream and is_tar(stream[1]):
        return read_tar(stream[1], budget)
    return None


def nested(tree: Tree, budget: Budget, depth: int = 1) -> Iterator[tuple[str, Tree]]:
    """Archives inside the archive, as (path!, tree)."""
    for path, entry in list(tree.files.items()):
        if len(entry.data) < 32 or not entry.data.startswith((b"PK\x03\x04", b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\0")) \
                and not is_tar(entry.data):
            continue
        if depth >= budget.depth:
            tree.gaps.append(Gap("too-deep", path))
            continue
        inner = open_archive(entry.data, budget)
        if inner is not None:
            yield path, inner
            for sub, t in nested(inner, budget, depth + 1):
                yield f"{path}!/{sub}", t
