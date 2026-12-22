"""One offline page in both languages. Everything from the scanned file is escaped, and the page may not load anything.

Each sentence is written twice, once per language, and the stylesheet shows one. So the page also works with scripts off.
"""
from __future__ import annotations

import base64
import hashlib
import re
from functools import lru_cache
from html import escape as e
from importlib import resources

from ..model import LEVELS, Fact, Finding, Gap, Report
from ..words import GAPS, PARTS, RULES, UI, WHEN, Pair, headline, lead

DIGITS = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
MAX_TILES = 96
CHEVRON = '<svg class="chev" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 7.5 5 5 5-5"/></svg>'
LOGO = ('<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M4 12h24v14a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3z" fill="#C99B63"/><path d="M4 12 8 5l8 3v4z" fill="#DDB680"/>'
        '<path d="M28 12 24 5l-8 3v4z" fill="#B7864C"/><circle cx="16" cy="20" r="5" fill="#FFE2A6"/></svg>')
SUN = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="10" cy="10" r="3.6"/><path d="M10 2v1.6M10 16.4V18M2 10h1.6M16.4 10H18M4.3 4.3l1.2 1.2M14.5 14.5l1.2 1.2M4.3 15.7l1.2-1.2M14.5 5.5l1.2-1.2"/></svg>'
SEARCHED = '<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><circle cx="21" cy="21" r="13"/><path d="m31 31 10 10"/></svg>'


@lru_cache(None)
def _asset(name: str) -> bytes:
    return (resources.files("kashf.report") / name).read_bytes()


@lru_cache(None)
def _style() -> str:
    def inline(m: re.Match[str]) -> str:
        return f"url(data:font/woff2;base64,{base64.b64encode(_asset('fonts/' + m[1])).decode()})"
    fonts = _asset("fonts/fonts.css").decode()
    fonts = "".join(b for b in re.findall(r"@font-face \{.*?\n\}\n?", fonts, re.S) if "italic.woff2" not in b)
    return re.sub(r"url\(([\w-]+\.woff2)\)", inline, fonts) + _asset("report.css").decode()


def t(pair: Pair, **values: str) -> str:
    """Both languages. Values come from the scanned file, so each is escaped and kept in its own direction."""
    out = []
    for lang, text in zip(("en", "ar"), pair, strict=True):
        s = e(text)
        for k, v in values.items():
            s = s.replace("{" + k + "}", f"<bdi>{e(v)}</bdi>")
        out.append(f'<span class="{lang}" lang="{lang}">{s}</span>')
    return "".join(out)


def ar_numbers(pair: Pair) -> Pair:
    return pair[0], pair[1].translate(DIGITS)


def count(key: str, n: int) -> str:
    return t(ar_numbers((UI[key][0].replace("{n}", f"{n:,}"), UI[key][1].replace("{n}", str(n)))))


def plain(pair: Pair) -> str:
    return f"{pair[0]} / {pair[1]}"


def _finding(f: Finding, fid: str, is_open: bool) -> str:
    title, why, todo = RULES[f.rule]
    values = {k: v for k, v in f.values.items() if k not in ("en", "ar")}
    if "en" in f.values:  # a sentence that is itself translated
        why = why[0].replace("{en}", f.values["en"][:1].upper() + f.values["en"][1:]), why[1].replace("{ar}", f.values["ar"])
    when = f' · {t(WHEN[f.when])}' if f.when else ""
    body = [f"<p>{t(why, **values)}</p>"]
    if f.snippet:
        body.append(f"<pre>{e(f.snippet)}</pre>")
    if hidden := f.values.get("hidden"):
        body.append(f'<div class="dec"><b>{t(UI["decoded"])}</b><pre>{e(hidden)}</pre></div>')
    if f.also:
        shown = ", ".join(f"<code>{e(p)}</code>" for p in f.also[:6])
        rest = f" {count('more', len(f.also) - 6)}" if len(f.also) > 6 else ""
        body.append(f'<p class="quiet">{t(UI["also"])} {shown}{rest}</p>')
    body.append(f'<div class="todo"><b>{t(UI["todo"])}</b>{t(todo)}</div>')
    return (f'<details class="f {f.level}" id="{fid}"{" open" if is_open else ""}><summary><span class="dot"></span><span class="ti">{t(title, **values)}</span>{CHEVRON}'
            f'<span class="pl"><code dir="ltr">{e(f.place)}</code>{when}</span></summary><div class="in">{"".join(body)}</div></details>')


def _box(r: Report, ids: dict[int, str]) -> str:
    worst: dict[str, tuple[str, str]] = {}
    for f in sorted(r.findings, key=lambda f: LEVELS.index(f.level)):
        worst.setdefault(f.path, (f.level, ids[id(f)]))
    names = sorted(r.files)
    if len(names) > MAX_TILES:
        lit = [n for n in names if n in worst][:MAX_TILES]
        rest = [n for n in names if n not in worst]
        step = max(1, len(rest) // max(1, MAX_TILES - len(lit)))
        names = sorted([*lit, *rest[::step][:MAX_TILES - len(lit)]])
    tiles = []
    for i, n in enumerate(names):
        style = f'style="--c:{i % 12}" data-f="{e(n[:300])}"'
        if n in worst:
            level, fid = worst[n]
            tiles.append(f'<a class="tile {level}" href="#{fid}" {style} aria-label="{e(n[:300])}"></a>')
        else:
            tiles.append(f'<span class="tile" {style}></span>')
    return (f'<div class="boxwrap"><div class="flap a"></div><div class="flap b"></div><div class="box"><div class="tray">{"".join(tiles)}<div class="lamp"></div></div>'
            f'<div class="label"><span>{count("files", len(r.files))}</span><output>{""}</output></div></div><p class="quiet">{t(UI["hint"])}</p></div>')


def _does(r: Report) -> str:
    def panel(key: str, facts: list[Fact], limit: int = 7) -> str:
        groups: dict[str, list[Fact]] = {}
        for f in facts:
            groups.setdefault(f.what, []).append(f)
        rows = []
        for what, where in list(groups.items())[:limit]:
            first = min(where, key=lambda f: ("install", "startup", "import", "called", "").index(f.when))
            note = f"<small>{t(WHEN[first.when])}</small>" if first.when else f'<small><code dir="ltr">{e(first.path)}</code></small>'
            rows.append(f'<li><code dir="ltr">{e(what)}</code>{note}</li>')
        if len(groups) > limit:
            rows.append(f'<li class="quiet">{count("more", len(groups) - limit)}</li>')
        inner = f"<ul>{''.join(rows)}</ul>" if rows else f'<p class="quiet">{t(UI["none"])}</p>'
        return inner if key == "contains" else f"<div><h3>{t(UI[key])}</h3>{inner}</div>"

    kinds = ["contains"] if r.lens == "firmware" else ["runs", "reads", "starts", "connects"]
    facts = {k: sorted((f for f in r.facts if f.kind == k), key=lambda f: ("install", "startup", "import", "called", "").index(f.when)) for k in kinds}
    if r.lens == "file":
        return ""
    if r.lens == "firmware":
        return f'<section><h2>{t(UI["contains"])}</h2><div class="does parts">{panel("contains", facts["contains"], 30)}</div></section>' if facts["contains"] else ""
    return f'<section><h2>{t(UI["does"])}</h2><div class="does">{"".join(panel(k, facts[k]) for k in kinds)}</div></section>'


def _layout(r: Report) -> str:
    if not r.parts:
        return ""
    total = max(1, sum(p.size for p in r.parts))
    bars, rows = [], []
    for p in r.parts:
        cls = f"k-{p.kind.split('-')[0]}"
        bars.append(f'<i class="{cls}" style="flex:{max(p.size / total, .004):.4f}"></i>')
        note = f" · {e(p.note)}" if p.note else ""
        rows.append(f'<li><i class="{cls}"></i><span>{t(PARTS.get(p.kind, (p.kind, p.kind)))}</span><small>{p.offset:#x} · {p.size:,} B{note}</small></li>')
    return f'<section><h2>{t(UI["layout"])}</h2><div class="strip" aria-hidden="true">{"".join(bars)}</div><ul class="legend">{"".join(rows)}</ul></section>'


def _gaps(gaps: list[Gap]) -> str:
    if not gaps:
        return ""
    groups: dict[str, list[Gap]] = {}
    for g in gaps:
        groups.setdefault(g.reason, []).append(g)
    rows = []
    for reason, found in groups.items():
        places = ", ".join(e(g.path + (f" ({g.detail})" if g.detail else "")) for g in found[:4])
        rest = f" {count('more', len(found) - 4)}" if len(found) > 4 else ""
        rows.append(f'<li><span>{t(GAPS[reason])}</span><span><code dir="ltr">{places}</code>{rest}</span></li>')
    return f'<section class="gaps"><h2>{t(UI["gaps"])}</h2><ul>{"".join(rows)}</ul></section>'


def _article(r: Report, n: int, hidden: bool) -> str:
    ids = {id(f): f"r{n}-f{i}" for i, f in enumerate(r.findings)}
    v = r.verdict
    about = " ".join(x for x in (r.about.get("name", ""), r.about.get("version", "")) if x) or r.about.get("system", "")
    groups = []
    for level in LEVELS:
        found = r.at(level)
        if found:
            cards = "".join(_finding(f, ids[id(f)], level == "stop" and i == 0) for i, f in enumerate(found))
            groups.append(f'<section class="group {level}"><h2>{t(UI[level])}</h2>{cards}</section>')
    if v == "nothing":
        groups.insert(0, f'<section><div class="empty">{SEARCHED}<p>{t(UI["foot"])}</p></div></section>')
    file = f'<p class="file"><bdi>{e(r.name)}</bdi>{f"<br><bdi>{e(about)}</bdi>" if about and about not in r.name else ""}</p>'
    role = f' role="tabpanel" aria-labelledby="t{n}"' if n >= 0 else ""
    return (f'<article id="r{n}" class="v-{v}"{role}{" hidden" if hidden else ""}><div class="hero"><div>{file}<h1>{t(headline(v, r.lens))}</h1>'
            f'<p class="lead">{t(ar_numbers(lead(v, len(r.at(v)) if v != "nothing" else 0)))}</p></div>{_box(r, ids)}</div>'
            f'{"".join(groups)}{_does(r)}{_layout(r)}{_gaps(r.gaps)}<footer><p>{t(UI["foot"])}</p><p><code dir="ltr">SHA-256 {e(r.sha256)}</code></p></footer></article>'
            .replace('<p><code dir="ltr">SHA-256 </code></p>', ""))


def page(reports: list[Report], lang: str = "en") -> str:
    worst = min(range(len(reports)), key=lambda i: ("stop", "look", "nothing").index(reports[i].verdict))
    script = _asset("report.js").decode()
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    tabs = ""
    if len(reports) > 1:
        tabs = '<div class="tabs" role="tablist">' + "".join(
            f'<button role="tab" id="t{i}" aria-controls="r{i}" aria-selected="{str(i == worst).lower()}" tabindex="{0 if i == worst else -1}">{e(r.name)}</button>'
            for i, r in enumerate(reports)) + "</div>"
    csp = f"default-src 'none'; style-src 'unsafe-inline'; font-src data:; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return (f'<!doctype html>\n<html lang="{lang}" dir="{"rtl" if lang == "ar" else "ltr"}" data-theme="light"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{csp}"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{e(reports[worst].name)} - Kashf</title><style>{_style()}</style></head><body><div class="wrap">'
            f'<header class="bar"><div class="logo">{LOGO}<span class="en" lang="en">Kashf</span><span class="ar" lang="ar">كشف</span></div>'
            f'<button class="pill" id="theme" aria-label="{plain(UI["theme"])}">{SUN}</button><button class="pill" id="lang" lang="ar">العربية</button></header>{tabs}'
            f'<main>{"".join(_article(r, i, i != worst) for i, r in enumerate(reports))}</main></div><script>{script}</script></body></html>')
