"""Build small firmware images with planted problems. Everything in them is invented."""
from __future__ import annotations

import gzip
import lzma
import struct
import zlib

FAKE_KEY = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(["QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2"] * 6) + "\n-----END RSA PRIVATE KEY-----\n"


def elf(*texts: str) -> bytes:
    """Not a real program: the first bytes of one, then the version texts a real one would contain."""
    return b"\x7fELF\x01\x01\x01" + bytes(57) + b"\0".join(t.encode() for t in texts) + bytes(600)


# hash of "admin" made with: openssl passwd -1 -salt probe001 admin
ROOT: dict[str, str | bytes] = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nsupport:x:0:0:helper:/:/bin/sh\nnobody:x:99:99::/:/bin/false\n",
    "etc/shadow": "root:$1$probe001$JY2XXjC4c5GY2cCVccDb6/:18000:0:99999:7:::\nsupport::18000:0:99999:7:::\nnobody:*:18000:0:99999:7:::\n",
    "etc/init.d/rcS": "#!/bin/sh\nmount -t proc proc /proc\ntelnetd -l /bin/sh &\n/usr/sbin/httpd -h /www\n",
    "etc/config/system": "config system\n\toption hostname 'HomeRouter'\n\toption remote_management '1'\n",
    "etc/ssl/server.key": FAKE_KEY,
    "etc/openwrt_release": "DISTRIB_DESCRIPTION='Invented Router OS 1.2'\n",
    "usr/sbin/update.sh": "#!/bin/sh\nwget http://updates.example.invalid/firmware.bin -O /tmp/fw.bin && mtd write /tmp/fw.bin firmware\n",
    "bin/busybox": elf("BusyBox v1.19.4 (2014-03-01 10:00:00 UTC)", "telnetd"),
    "usr/sbin/dnsmasq": elf("dnsmasq-2.62", "failed to create listening socket"),
    "www/index.html": "<h1>Welcome</h1>",
}
PLANTED = {("old-kernel", "unpacked-2040"), ("default-password", "etc/shadow"), ("no-password", "etc/shadow"), ("second-root", "etc/passwd"), ("open-shell", "etc/init.d/rcS"),
           ("open-to-internet", "etc/config/system"), ("private-key", "etc/ssl/server.key"), ("unsafe-update", "usr/sbin/update.sh"),
           ("known-hole", "bin/busybox"), ("known-hole", "usr/sbin/dnsmasq")}


def raw(v: str | bytes) -> bytes:
    return v.encode() if isinstance(v, str) else v


def cpio(files: dict[str, str | bytes], links: dict[str, str] | None = None) -> bytes:
    out = b""
    rows = [(n, raw(b), 0o100644) for n, b in files.items()] + [(n, t.encode(), 0o120777) for n, t in (links or {}).items()] + [("TRAILER!!!", b"", 0)]
    for i, (name, body, mode) in enumerate(rows):
        n = name.encode() + b"\0"
        head = b"070701" + b"".join(b"%08x" % v for v in (i, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(n), 0)) + n
        out += head + bytes(-len(head) % 4) + body + bytes(-len(body) % 4)
    return out


def uimage(body: bytes, name: str) -> bytes:
    head = struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0, len(body), 0x80000000, 0x80000000, zlib.crc32(body), 5, 5, 2, 3, name.encode())
    return head + body


def router(root: bytes, packer: str = "gzip") -> bytes:
    """Start-up program, header, packed kernel, padding, file system: the usual order in flash memory."""
    kernel = b"Linux version 2.6.36 (builder@example) #1 Sat Mar 1 2014\0" + b"kernel code " * 3000
    packed = gzip.compress(kernel, mtime=0) if packer == "gzip" else lzma.compress(kernel, format=lzma.FORMAT_ALONE)
    image = b"\xff" * 8192 + uimage(packed, "Linux-2.6.36")
    image += b"\xff" * (-len(image) % 65536)
    return image + root
