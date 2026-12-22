"""Read a SquashFS 4.0 image, the read-only file system inside most home routers and cameras.

Written from the format description at https://dr-emann.github.io/squashfs/ and checked against images made by mksquashfs.
"""
from __future__ import annotations

import lzma
import struct
import zlib
from dataclasses import dataclass

from .model import Entry, Gap
from .unpack import STREAM_ERRORS, Budget, TooBig, Tree

MAGIC = b"hsqs"
COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
NONE = 0xFFFFFFFF


class Damaged(Exception):
    pass


@dataclass
class Super:
    inodes: int
    block: int
    frags: int
    comp: int
    ids: int
    root: int
    size: int
    inode_table: int
    dir_table: int
    frag_table: int


def read_super(data: bytes, at: int = 0) -> Super | None:
    if data[at:at + 4] != MAGIC or len(data) < at + 96:
        return None
    v = struct.unpack_from("<4sIIIIHHHHHHQQQQQQQQ", data, at)
    major, minor = v[9], v[10]
    if (major, minor) != (4, 0) or not 4096 <= v[3] <= 1 << 20 or v[3] != 1 << v[6]:
        return None
    return Super(v[1], v[3], v[4], v[5], v[8], v[11], v[12], v[15], v[16], v[17])


def _old_lzma(raw: bytes, limit: int) -> bytes:
    """Some tools write the size and an end mark together, which liblzma refuses. Then the size is blanked out."""
    try:
        return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=1 << 28).decompress(raw, limit)
    except lzma.LZMAError:
        raw = raw[:5] + b"\xff" * 8 + raw[13:]
        return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=1 << 28).decompress(raw, limit)


class Image:
    def __init__(self, data: bytes, budget: Budget) -> None:
        sb = read_super(data)
        if sb is None:
            raise Damaged("no SquashFS 4.0 header")
        self.data, self.sb, self.budget = data, sb, budget
        self.meta: dict[int, tuple[bytes, int]] = {}
        self.frag_cache: dict[int, bytes] = {}

    def _unpack(self, raw: bytes, limit: int) -> bytes:
        comp = self.sb.comp
        if comp == 1:
            out = zlib.decompressobj().decompress(raw, limit)
        elif comp == 4:
            out = lzma.LZMADecompressor(memlimit=1 << 28).decompress(raw, limit)
        elif comp == 2:
            out = _old_lzma(raw, limit)
        else:
            raise Damaged(f"{COMPRESSION.get(comp, comp)} compression is not supported yet")
        self.budget.take(len(out))
        return out

    def _meta_block(self, at: int) -> tuple[bytes, int]:
        """One 8 KB metadata block and where the next one starts."""
        if at not in self.meta:
            if at + 2 > len(self.data):
                raise Damaged("table outside the image")
            (head,) = struct.unpack_from("<H", self.data, at)
            size = head & 0x7FFF
            raw = self.data[at + 2:at + 2 + size]
            self.meta[at] = (raw if head & 0x8000 else self._unpack(raw, 8192), at + 2 + size)
        return self.meta[at]

    def _read(self, block: int, offset: int, n: int) -> tuple[bytes, int, int]:
        out = bytearray()
        while len(out) < n:
            body, after = self._meta_block(block)
            piece = body[offset:offset + n - len(out)]
            out += piece
            offset += len(piece)
            if len(out) < n:
                if not body:
                    raise Damaged("empty table block")
                block, offset = after, 0
        return bytes(out), block, offset

    def _fragment(self, index: int) -> bytes:
        if index not in self.frag_cache:
            if index >= self.sb.frags:
                raise Damaged("fragment number out of range")
            at = self.sb.frag_table + index // 512 * 8
            if at + 8 > len(self.data):
                raise Damaged("fragment table outside the image")
            (table,) = struct.unpack_from("<Q", self.data, at)
            raw, _, _ = self._read(table, index % 512 * 16, 16)
            start, size, _ = struct.unpack("<QII", raw)
            self.frag_cache[index] = self._block(start, size)
            if len(self.frag_cache) > 32:
                self.frag_cache.pop(next(iter(self.frag_cache)))
        return self.frag_cache[index]

    def _block(self, start: int, size: int) -> bytes:
        real = size & 0xFFFFFF
        raw = self.data[start:start + real]
        if len(raw) != real:
            raise Damaged("data outside the image")
        return raw if size & 0x1000000 else self._unpack(raw, self.sb.block)

    def _file(self, start: int, frag: int, frag_at: int, size: int, sizes: tuple[int, ...]) -> bytes:
        out = bytearray()
        for i, s in enumerate(sizes):
            want = min(self.sb.block, size - i * self.sb.block)
            out += self._block(start, s) if s & 0xFFFFFF else bytes(want)
            start += s & 0xFFFFFF
        if frag != NONE:
            tail = size - len(sizes) * self.sb.block
            out += self._fragment(frag)[frag_at:frag_at + tail]
        if len(out) != size:
            raise Damaged("file is shorter than it says")
        return bytes(out)

    def walk(self) -> Tree:
        tree = Tree()
        seen: set[int] = set()
        todo: list[tuple[str, int]] = [("", self.sb.root)]
        while todo:
            path, ref = todo.pop()
            try:
                self.budget.count()
                self._inode(path, ref, tree, todo, seen)
            except (Damaged, struct.error, *STREAM_ERRORS) as e:
                tree.gaps.append(Gap("damaged", path or "/", str(e)))
        return tree

    def _inode(self, path: str, ref: int, tree: Tree, todo: list[tuple[str, int]], seen: set[int]) -> None:
        block, off = self.sb.inode_table + (ref >> 16), ref & 0xFFFF
        head, block, off = self._read(block, off, 16)
        kind, mode = struct.unpack_from("<HH", head)
        if kind in (1, 8):  # folder
            if ref in seen:
                raise Damaged("a folder contains itself")
            seen.add(ref)
            if kind == 1:
                raw, _, _ = self._read(block, off, 16)
                d_block, _, d_size, d_off, _ = struct.unpack("<IIHHI", raw)
            else:
                raw, _, _ = self._read(block, off, 24)
                _, d_size, d_block, _, _, d_off, _ = struct.unpack("<IIIIHHI", raw)
            self._folder(path, d_block, d_off, d_size - 3, todo)
        elif kind in (2, 9):  # file
            if kind == 2:
                raw, block, off = self._read(block, off, 16)
                start, frag, frag_at, size = struct.unpack("<IIII", raw)
            else:
                raw, block, off = self._read(block, off, 40)
                start, size, _, _, frag, frag_at, _ = struct.unpack("<QQQIIII", raw)
            if size > self.budget.file:
                tree.put(path, Entry(b"", mode, size=size))
                tree.gaps.append(Gap("too-big", path))
                return
            count = size // self.sb.block if frag != NONE else -(-size // self.sb.block)
            raw, _, _ = self._read(block, off, count * 4)
            tree.put(path, Entry(self._file(start, frag, frag_at, size, struct.unpack(f"<{count}I", raw)), mode))
        elif kind in (3, 10):  # symbolic link
            raw, block, off = self._read(block, off, 8)
            size = struct.unpack("<II", raw)[1]
            if size > 65536:
                raise Damaged("link target too long")
            target, _, _ = self._read(block, off, size)
            tree.put(path, Entry(b"", mode, target.decode("utf-8", "replace")))
        # devices, pipes and sockets carry no content

    def _folder(self, path: str, block: int, off: int, left: int, todo: list[tuple[str, int]]) -> None:
        block += self.sb.dir_table
        while left > 0:
            raw, block, off = self._read(block, off, 12)
            count, start, _ = struct.unpack("<III", raw)
            left -= 12
            if count > 255:
                raise Damaged("folder list is broken")
            for _ in range(count + 1):
                raw, block, off = self._read(block, off, 8)
                at, _, _, name_len = struct.unpack("<HhHH", raw)
                name, block, off = self._read(block, off, name_len + 1)
                left -= 9 + name_len
                text = name.decode("utf-8", "replace")
                todo.append((f"{path}/{text}" if path else text, start << 16 | at))


def read_squashfs(data: bytes, budget: Budget) -> Tree:
    try:
        return Image(data, budget).walk()
    except (Damaged, struct.error, *STREAM_ERRORS) as e:
        tree = Tree()
        tree.gaps.append(Gap("damaged", "", str(e)))
        return tree


__all__ = ["COMPRESSION", "MAGIC", "Damaged", "Image", "TooBig", "read_squashfs", "read_super"]
