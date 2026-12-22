"""The terminal and JSON."""
from __future__ import annotations

import json

from ..code.rules import show
from ..model import LEVELS, Report
from ..words import GAPS, UI, WHEN, headline, lead, sentences


def terminal(r: Report, lang: str, colour: bool) -> str:
    i = 1 if lang == "ar" else 0

    def paint(code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if colour else text

    v = r.verdict
    code = {"stop": "1;31", "look": "1;33", "nothing": "1;32"}
    out = ["", show(r.name, 200), paint(code[v], headline(v, r.lens)[i]), lead(v, len(r.at(v)) if v != "nothing" else 0)[i]]
    for level, c in zip(LEVELS, ("1;31", "1;33", "1;36"), strict=True):
        if found := r.at(level):
            out += ["", paint(c, UI[level][i])]
            for f in found[:40]:
                title, why, todo = sentences(f)
                out += [f"  {paint('1', title[i])}", f"    {show(f.place, 300)}" + (f" ({WHEN[f.when][i]})" if f.when else "")]
                if level != "note":
                    en_ar = why[i].replace("{en}", f.values.get("en", "")).replace("{ar}", f.values.get("ar", ""))
                    out += [f"    {en_ar}"]
                    out += [paint("2", f"    > {f.snippet}")] if f.snippet else []
                    if hidden := f.values.get("hidden"):
                        out += [paint("33", f"    {UI['decoded'][i]}: {show(hidden, 300)}")]
                    out += [f"    {UI['todo'][i]}: {todo[i]}"]
    if r.gaps:
        out += ["", paint("1", UI["gaps"][i])]
        for reason in dict.fromkeys(g.reason for g in r.gaps):
            places = [show(g.path, 100) for g in r.gaps if g.reason == reason]
            more = f" (+{len(places) - 3})" if len(places) > 3 else ""
            out.append(f"  {GAPS[reason][i]}: {', '.join(places[:3])}{more}")
    return "\n".join(out) + "\n"


def as_json(reports: list[Report]) -> str:
    return json.dumps([{
        "file": r.name, "lens": r.lens, "result": {"nothing": "nothing found"}.get(r.verdict, r.verdict), "sha256": r.sha256, "about": r.about,
        "findings": [{"rule": f.rule, "level": f.level, "path": f.path, "line": f.line, "when": f.when, "title": sentences(f)[0][0],
                      "why": sentences(f)[1][0], "snippet": f.snippet, "values": f.values, "also": f.also} for f in r.findings],
        "does": [{"kind": f.kind, "what": f.what, "path": f.path, "line": f.line, "when": f.when} for f in r.facts],
        "parts": [vars(p) for p in r.parts], "not_checked": [vars(g) for g in r.gaps],
    } for r in reports], ensure_ascii=False, indent=2)
