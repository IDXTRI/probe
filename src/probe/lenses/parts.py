"""Programs commonly found in routers and cameras, how they write their version, and a few well-known public holes.

Version ranges were read from the NVD (nvd.nist.gov) on 2026-12-22. The list is short on purpose: each entry is one an
owner has a reason to care about. It is not a full vulnerability database, and the report says so.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Hole:
    cve: str
    first: str  # first affected version, "" for all before
    last: str  # last affected version, included
    en: str
    ar: str


@dataclass(frozen=True)
class Program:
    name: str
    version: re.Pattern[bytes]
    holes: tuple[Hole, ...] = ()


def _p(s: bytes) -> re.Pattern[bytes]:
    return re.compile(s)


PROGRAMS: list[Program] = [
    Program("BusyBox", _p(rb"BusyBox v(\d+\.\d+(?:\.\d+)?)"), (
        Hole("CVE-2016-2148", "", "1.24.2", "a flaw in the part that asks the network for an address", "ثغرة في الجزء الذي يطلب عنوانًا من الشبكة"),
        Hole("CVE-2021-42386", "1.16.0", "1.33.1", "a memory flaw in the awk tool", "ثغرة ذاكرة في أداة awk"),
    )),
    Program("Dropbear SSH", _p(rb"(?:SSH-2\.0-dropbear_|Dropbear (?:SSH )?(?:server |sshd |multi-purpose )?v)(\d+\.\d+)"), (
        Hole("CVE-2016-7406", "", "2016.73", "a flaw that can let a stranger run commands over SSH", "ثغرة قد تسمح لغريب بتنفيذ أوامر عبر SSH"),
        Hole("CVE-2017-9078", "", "2017.74", "a memory flaw in the SSH server", "ثغرة ذاكرة في خادم SSH"),
    )),
    Program("OpenSSL", _p(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}"), (
        Hole("CVE-2014-0160", "1.0.1", "1.0.1f", "Heartbleed: strangers can read passwords and keys from memory",
             "ثغرة Heartbleed: يستطيع الغرباء قراءة كلمات المرور والمفاتيح من الذاكرة"),
        Hole("CVE-2022-0778", "1.0.2", "1.0.2zc", "a crafted certificate can freeze the device", "شهادة مصممة خصيصًا قد تجمّد الجهاز"),
        Hole("CVE-2022-0778", "1.1.0", "1.1.1m", "a crafted certificate can freeze the device", "شهادة مصممة خصيصًا قد تجمّد الجهاز"),
        Hole("CVE-2022-0778", "3.0.0", "3.0.1", "a crafted certificate can freeze the device", "شهادة مصممة خصيصًا قد تجمّد الجهاز"),
    )),
    Program("dnsmasq", _p(rb"dnsmasq-(\d+\.\d+)|[Dd]nsmasq version (\d+\.\d+)"), (
        Hole("CVE-2017-14491", "", "2.77", "a crafted name lookup can take over the router", "طلب اسم مصمم خصيصًا قد يسيطر على الراوتر"),
        Hole("CVE-2020-25681", "", "2.82", "forged name lookups can overflow its memory (DNSpooq)", "ردود أسماء مزورة قد تفسد الذاكرة (DNSpooq)"),
        Hole("CVE-2023-50387", "", "2.89", "a crafted name lookup can freeze it (KeyTrap)", "طلب اسم مصمم خصيصًا قد يجمّده (KeyTrap)"),
    )),
    Program("lighttpd", _p(rb"lighttpd[/-](\d+\.\d+\.\d+)"), (
        Hole("CVE-2019-11072", "", "1.4.53", "a crafted web address can crash the settings page", "عنوان مصمم خصيصًا قد يعطّل صفحة الإعدادات"),
    )),
    Program("Samba", _p(rb"[Ss]amba (?:version )?(\d+\.\d+\.\d+)|Version (\d+\.\d+\.\d+)-Samba"), (
        Hole("CVE-2017-7494", "3.5.0", "4.4.13", "file sharing can be used to run a stranger's program", "يمكن استغلال مشاركة الملفات لتشغيل برنامج غريب"),
        Hole("CVE-2017-7494", "4.5.0", "4.5.9", "file sharing can be used to run a stranger's program", "يمكن استغلال مشاركة الملفات لتشغيل برنامج غريب"),
        Hole("CVE-2017-7494", "4.6.0", "4.6.3", "file sharing can be used to run a stranger's program", "يمكن استغلال مشاركة الملفات لتشغيل برنامج غريب"),
    )),
    Program("GoAhead", _p(rb"GoAhead(?:-Webs)?[ /-]v?(\d+\.\d+\.\d+)"), (
        Hole("CVE-2017-17562", "", "3.6.4", "the settings page can be used to run a stranger's program", "يمكن استغلال صفحة الإعدادات لتشغيل برنامج غريب"),
    )),
    Program("pppd", _p(rb"pppd (?:version )?(\d+\.\d+\.\d+)|pppd\0+(\d+\.\d+\.\d+)\0"), (
        Hole("CVE-2020-8597", "2.4.2", "2.4.8", "the internet provider's side of the line can take over the router",
             "يمكن لمن هو في جهة مزود الإنترنت السيطرة على الراوتر"),
    )),
    Program("libupnp", _p(rb"(?:Portable SDK for UPnP devices|libupnp)[ /-](\d+\.\d+\.\d+)"), (
        Hole("CVE-2012-5958", "", "1.6.17", "one message on the network can take over the device", "رسالة واحدة على الشبكة قد تسيطر على الجهاز"),
    )),
    Program("curl", _p(rb"(?:libcurl/|curl )(\d+\.\d+\.\d+)"), (
        Hole("CVE-2023-38545", "7.69.0", "8.3.0", "a memory flaw when a SOCKS5 proxy is used", "ثغرة ذاكرة عند استخدام وسيط SOCKS5"),
    )),
    Program("hostapd", _p(rb"hostapd v(\d+\.\d+)")),
    Program("Linux", _p(rb"Linux version (\d+\.\d+\.\d+)")),
    Program("Boa", _p(rb"Boa/(\d+\.\d+\.\d+(?:rc\d+)?)")),
    Program("U-Boot", _p(rb"U-Boot (\d{4}\.\d{2}|\d+\.\d+\.\d+)")),
    Program("uClibc", _p(rb"uClibc(?:-ng)?[ -](\d+\.\d+\.\d+)")),
    Program("miniupnpd", _p(rb"[Mm]ini[Uu][Pp]n[Pp]d/(\d+\.\d+)")),
    Program("OpenSSH", _p(rb"OpenSSH_(\d+\.\d+)")),
]
# No longer maintained by anyone, whatever the version.
ABANDONED = {"Boa"}


def key(version: str) -> tuple[tuple[int, str], ...]:
    """1.0.1f sorts after 1.0.1 and before 1.0.2; 2.9 before 2.10; 1.0.2zd after 1.0.2u."""
    out = []
    for piece in version.split("."):
        m = re.match(r"(\d+)(.*)", piece)
        out.append((int(m[1]), m[2]) if m else (0, piece))
    while out and out[-1] == (0, ""):
        out.pop()
    return tuple(out)


def affected(program: Program, version: str) -> list[Hole]:
    v = key(version)
    return [h for h in program.holes if key(h.first or "0") <= v <= key(h.last)]


# Real programs often keep the version on its own and put the sentence together when they print it.
APART = {
    "Samba": (_p(rb"(?i)samba"), _p(rb"(?<![\w.])Version ([34]\.\d{1,2}\.\d{1,2})\0")),
    "Dropbear SSH": (_p(rb"Dropbear (?:server |sshd )?v%s|SSH-2\.0-dropbear"), _p(rb"(?<![\w.])(20[12]\d\.\d\d|0\.[45]\d)\0")),
    "dnsmasq": (_p(rb"[Dd]nsmasq version %s|dnsmasq-%s"), _p(rb"(?<![\w.%-])(2\.\d\d)(?:rc\d+|test\d+)?\0")),
}


def find(data: bytes) -> list[tuple[Program, str, int]]:
    """(program, version, offset) for each version text in a file."""
    out = []
    for p in PROGRAMS:
        if m := p.version.search(data):
            version = next(g for g in m.groups() if g).decode("ascii", "replace")
            out.append((p, version, m.start()))
        elif p.name in APART and APART[p.name][0].search(data) and (m := APART[p.name][1].search(data)):
            out.append((p, m[1].decode("ascii"), m.start()))
    return out
