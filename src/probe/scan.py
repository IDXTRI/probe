"""Pick the lens and run it."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import fetch
from .code import rules
from .lenses import firmware, package
from .model import Entry, Finding, Gap, Report
from .unpack import Budget, TooBig, Tree, open_archive


def scan_bytes(name: str, data: bytes, kind: str = "", about: dict[str, str] | None = None, budget: Budget | None = None) -> Report:
    report = Report(name, kind or "file", len(data), hashlib.sha256(data).hexdigest(), about=dict(about or {}))
    budget = budget or Budget()
    try:
        _scan(report, name, data, kind, budget)
    except TooBig as e:
        report.gaps.append(Gap("budget", name, str(e)))
        report.add(Finding("too-large", "look", name, 0, "", values={"what": str(e)}))
    return report.finish()


def _scan(report: Report, name: str, data: bytes, kind: str, budget: Budget) -> None:
    if kind != "firmware" and (tree := open_archive(data, budget)) is not None:
        found = kind or what_is(name, tree)
        if found:
            report.lens = "npm" if found == "npm" else "pypi"
            package.inspect(report, tree, found, budget)
            return
        if any(re.search(r"(^|/)etc/(passwd|init\.d/)", p) for p in tree.files):
            report.lens = "firmware"
            firmware.look(report, tree)
            return
    if kind == "firmware" or firmware.looks_like(data):
        report.lens = "firmware"
        firmware.inspect(report, data, budget)
        return
    # No lens for this kind yet. Say so, and still do the checks that make sense for any file.
    report.lens = "file"
    tree = open_archive(data, Budget()) or Tree(files={name: Entry(data)})
    for written, why in tree.escapes:
        report.add(Finding("escapes", "stop", rules.show(written, 200), 0, rules.show(written), values={"what": why}))
    for path, entry in tree.files.items():
        if rules.EICAR.encode() in entry.data[:4096]:
            report.add(Finding("eicar", "stop", path, 1))
    report.files = {p: len(e.data) or e.size for p, e in tree.files.items()}
    report.gaps += [*tree.gaps, Gap("no-lens", name)]


def what_is(name: str, tree: Tree) -> str:
    files = tree.files
    if any(re.match(r"[^/]+\.dist-info/", p) for p in files):
        return "wheel"
    roots = {p.split("/", 1)[0] for p in files}
    for r in ["", *(f"{x}/" for x in sorted(roots)[:3])]:
        if f"{r}package.json" in files:
            return "npm"
        if f"{r}PKG-INFO" in files or f"{r}setup.py" in files or f"{r}pyproject.toml" in files:
            return "sdist"
    return ""


def scan_folder(folder: Path) -> Report:
    """An unpacked package or root file system. Links are noted, never followed."""
    tree, budget, total = Tree(), Budget(), 0
    for top, dirs, names in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv") and not os.path.islink(os.path.join(top, d))]
        for n in names:
            p = Path(top, n)
            rel = p.relative_to(folder).as_posix()
            budget.count()
            if p.is_symlink():
                tree.put(rel, Entry(b"", link=os.readlink(p)))
            elif p.is_file():
                size = p.stat().st_size
                if size > budget.file:
                    tree.put(rel, Entry(b"", size=size))
                    tree.gaps.append(Gap("too-big", rel))
                    continue
                body = p.read_bytes()
                budget.take(len(body))
                total += len(body)
                tree.put(rel, Entry(body))
    return scan_tree(folder.resolve().name, tree, budget, total)


def scan_tree(name: str, tree: Tree, budget: Budget | None = None, size: int = 0) -> Report:
    report = Report(name, "file", size)
    kind = what_is(name, tree)
    if kind:
        report.lens = "npm" if kind == "npm" else "pypi"
        package.inspect(report, tree, kind, budget or Budget())
    else:
        report.lens = "firmware"
        firmware.look(report, tree)
    return report.finish()


def scan_registry(registry: str, spec: str) -> list[Report]:
    return [scan_bytes(d.file, d.data, d.kind, d.about) for d in (fetch.npm if registry == "npm" else fetch.pypi)(spec)]
