"""Get a package's archive straight from the registry. Never calls npm or pip, which can run the package's own scripts.

Only the package name and version leave this computer. Downloads stay in memory.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .unpack import MB

MAX = 200 * MB
HOSTS = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}


class FetchError(Exception):
    pass


@dataclass
class Download:
    file: str
    data: bytes
    kind: str  # npm, wheel, sdist
    about: dict[str, str] = field(default_factory=dict)


class _StayHome(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _check(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise FetchError(f"refused to fetch from {parts.hostname}")


def _get(url: str, limit: int) -> bytes:
    _check(url)
    try:
        with urllib.request.build_opener(_StayHome).open(url, timeout=30) as r:
            data: bytes = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise FetchError("not found" if e.code == 404 else f"the registry answered {e.code}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise FetchError(f"no connection ({e})") from e
    if len(data) > limit:
        raise FetchError("the package is too large")
    return data


def npm(spec: str) -> list[Download]:
    m = re.fullmatch(r"((?:@[\w.~-]+/)?[\w.~-]+)(?:@([\w.+~-]+))?", spec)
    if not m:
        raise FetchError("that is not a valid npm package name")
    name, version = m[1], m[2] or "latest"
    meta = json.loads(_get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/{version}", 20 * MB))
    dist = meta["dist"]
    data = _get(dist["tarball"], MAX)
    if integrity := dist.get("integrity"):
        algo, _, want = integrity.split(" ")[0].partition("-")
        if algo in ("sha512", "sha256", "sha1") and base64.b64encode(hashlib.new(algo, data).digest()).decode() != want:
            raise FetchError("the download does not match the registry's checksum")
    elif hashlib.sha1(data).hexdigest() != dist.get("shasum"):
        raise FetchError("the download does not match the registry's checksum")
    about = {"name": str(meta.get("name", name)), "version": str(meta.get("version", "")), "registry": "npm"}
    return [Download(dist["tarball"].rsplit("/", 1)[-1], data, "npm", about)]


def pypi(spec: str) -> list[Download]:
    """The source archive and one wheel. They can differ, and pip may choose either."""
    m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:==([\w.!+-]+))?", spec)
    if not m:
        raise FetchError("that is not a valid PyPI package name")
    meta = json.loads(_get(f"https://pypi.org/pypi/{m[1]}/{m[2] + '/' if m[2] else ''}json", 50 * MB))
    about = {"name": meta["info"]["name"], "version": meta["info"]["version"], "registry": "PyPI"}
    wheels = [u for u in meta["urls"] if u["packagetype"] == "bdist_wheel"]
    wheels.sort(key=lambda u: (not u["filename"].endswith("-any.whl"), "win_amd64" not in u["filename"], u["size"]))
    sources = [u for u in meta["urls"] if u["packagetype"] == "sdist"]
    out = []
    for u, kind in [(u, "wheel") for u in wheels[:1]] + [(u, "sdist") for u in sources[:1]]:
        data = _get(u["url"], MAX)
        if hashlib.sha256(data).hexdigest() != u["digests"]["sha256"]:
            raise FetchError("the download does not match the registry's checksum")
        out.append(Download(u["filename"], data, kind, about))
    if not out:
        raise FetchError("this version has no files")
    return out
