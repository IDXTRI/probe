"""probe npm NAME, probe pypi NAME, probe file PATH"""
from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .fetch import FetchError
from .model import Report
from .report.html import page
from .report.text import as_json, terminal
from .scan import scan_bytes, scan_folder, scan_registry


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser("probe", description="Look inside a package or a router's firmware before you trust it. Reads, never runs.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="what", required=True)
    for name, text in (("npm", "a package from npm, such as chalk or chalk@5.3.0"), ("pypi", "a package from PyPI, such as requests or requests==2.32.0"),
                       ("file", "a downloaded package, a firmware image, or an unpacked folder")):
        p = sub.add_parser(name, help=text)
        p.add_argument("target", help=text)
        p.add_argument("--lang", choices=("en", "ar"), default="en")
        p.add_argument("--format", choices=("text", "json", "html"), default="text")
        p.add_argument("--out", type=Path, help="write the report to this file (.html or .json is recognised)")
        p.add_argument("--open", action="store_true", help="show the page in your browser")
        p.add_argument("--fail-on", choices=("stop", "look", "never"), default="stop", help="exit with 1 when something is found at this level")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    try:
        reports = scan(a.what, a.target)
    except (FetchError, OSError) as e:
        print(f"probe: {e}", file=sys.stderr)
        return 2
    kind = a.out.suffix[1:].lower() if a.out and a.out.suffix.lower() in (".html", ".json") else a.format
    if a.open and not a.out:
        a.out, kind = Path("probe-report.html"), "html"
    if kind == "html":
        body = page(reports, a.lang)
    elif kind == "json":
        body = as_json(reports)
    else:
        colour = not a.out and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        body = "".join(terminal(r, a.lang, colour) for r in reports)
    if a.out:
        a.out.write_text(body, encoding="utf-8")
        print(a.out)
        if a.open:
            webbrowser.open(a.out.resolve().as_uri())
    else:
        print(body)
    verdicts = {r.verdict for r in reports}
    return int(a.fail_on != "never" and ("stop" in verdicts or a.fail_on == "look" and "look" in verdicts))


def scan(what: str, target: str) -> list[Report]:
    if what != "file":
        return scan_registry(what, target)
    path = Path(target)
    return [scan_folder(path) if path.is_dir() else scan_bytes(path.name, path.read_bytes())]
