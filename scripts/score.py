"""Planted problems found and missed. Usage: python scripts/score.py [-v] [--second | --third]

--second checks the later set in tests/blind_samples_2.py, which has only harmless packages and clean images.
--third checks the settings of 12 more devices in tests/blind_samples_3.py, which has firmware only.

The samples in tests/blind_samples.py were written by a separate AI agent that was told not to look at the detector.
A package counts as found when the result is "stop" or "look". A firmware problem counts when a finding points at its file.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
ROOT = Path(__file__).parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
import blind_samples as blind  # noqa: E402
import blind_samples_2 as second  # noqa: E402
import blind_samples_3 as third  # noqa: E402

from probe.model import Entry, Report  # noqa: E402
from probe.scan import scan_tree  # noqa: E402
from probe.unpack import Tree  # noqa: E402

verbose = "-v" in sys.argv
if "--second" in sys.argv:
    blind = second
if "--third" in sys.argv:
    blind = third


def tree(files: dict[str, str | bytes], links: dict[str, str] | None = None) -> Tree:
    t = Tree({p: Entry(b.encode() if isinstance(b, str) else b) for p, b in files.items()})
    t.files.update({p: Entry(b"", link=to) for p, to in (links or {}).items()})
    return t


def brief(r: Report) -> str:
    return "; ".join(f"{f.level}:{f.rule}@{f.place}({f.when})" for f in r.findings) or "nothing"


missed, stops = [], 0
for s in getattr(blind, "SUSPICIOUS", []):
    r = scan_tree(s.name, tree(dict(s.files)))
    stops += r.verdict == "stop"
    if r.verdict == "nothing":
        missed.append(s)
        if verbose:
            print(f"MISSED {s.name} [{s.kind}] {s.problem}\n       {brief(r)}")
alarms = []
for s in getattr(blind, "HARMLESS", []):
    r = scan_tree(s.name, tree(dict(s.files)))
    if r.verdict != "nothing":
        alarms.append((r.verdict, s.name))
        if verbose:
            print(f"ALARM  {s.name} [{s.kind}]\n       {brief(r)}")
total = found = 0
extra = []
for f in blind.FIRMWARE:
    r = scan_tree(f.name, tree(f.files, f.links))
    places = {x.path for x in r.findings}
    for path, what in f.problems:
        total += 1
        if path in places:
            found += 1
        elif verbose:
            print(f"MISSED {f.name}: {path}: {what}")
    if not f.problems:
        bad = [x for x in r.findings if x.level != "note"]
        extra += bad
        if verbose and bad:
            print(f"ALARM  {f.name}: {brief(r)}")
n = len(getattr(blind, "SUSPICIOUS", []))
harmless = len(getattr(blind, "HARMLESS", []))
clean = sum(not f.problems for f in blind.FIRMWARE)
print(f"packages with a planted problem: {n - len(missed)} of {n} found ({stops} as stop), {len(missed)} missed: {[s.name for s in missed]}")
print(f"harmless look-alike packages:    {len(alarms)} of {harmless} false alarms: {alarms}")
print(f"planted firmware problems:       {found} of {total} found")
print(f"clean firmware:                  {len(extra)} false alarms in {clean} images")
