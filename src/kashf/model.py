"""What every lens produces: facts (what it does), findings (what looks wrong) and gaps (what was not read)."""
from __future__ import annotations

from dataclasses import dataclass, field

LEVELS = ("stop", "look", "note")
# Within one level, what a person should read first.
FIRST = ("secret-theft", "env-theft", "reverse-shell", "destroys", "open-shell", "no-password", "default-password", "left-in-login", "second-root", "telnet")
WHEN = ("install", "startup", "import", "called")


@dataclass
class Finding:
    rule: str
    level: str
    path: str
    line: int = 0
    snippet: str = ""
    when: str = ""  # one of WHEN, for code
    values: dict[str, str] = field(default_factory=dict)  # fills the sentence in words.py
    also: list[str] = field(default_factory=list)  # other places with the same finding

    @property
    def place(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path


@dataclass(frozen=True)
class Fact:
    """Something the code does, whether or not it is suspicious."""
    kind: str  # runs, reads, starts, connects, listens, contains
    what: str
    path: str
    line: int = 0
    when: str = ""


@dataclass
class Part:
    """One piece of a firmware image, or one archive inside another."""
    kind: str
    offset: int
    size: int
    note: str = ""


@dataclass
class Entry:
    data: bytes
    mode: int = 0o644
    link: str = ""  # target, for symbolic links
    size: int = 0  # real size when the content was too large to keep


@dataclass
class Gap:
    reason: str  # key in words.py
    path: str
    detail: str = ""


@dataclass
class Report:
    name: str
    lens: str  # npm, pypi, firmware, file
    size: int = 0
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    facts: list[Fact] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)
    files: dict[str, int] = field(default_factory=dict)  # path -> size
    about: dict[str, str] = field(default_factory=dict)

    def add(self, f: Finding) -> None:
        """The same rule in the same file is one finding with several places."""
        for old in self.findings:
            if old.rule == f.rule and old.path == f.path and old.values == f.values:
                if f.place != old.place and f.place not in old.also:
                    old.also.append(f.place)
                if LEVELS.index(f.level) < LEVELS.index(old.level):
                    old.level, old.when = f.level, f.when
                return
        self.findings.append(f)

    def at(self, level: str) -> list[Finding]:
        return [f for f in self.findings if f.level == level]

    @property
    def verdict(self) -> str:
        """stop, look or nothing. There is deliberately no "safe"."""
        return "stop" if self.at("stop") else "look" if self.at("look") else "nothing"

    def finish(self) -> Report:
        self.findings.sort(key=lambda f: (
            LEVELS.index(f.level), FIRST.index(f.rule) if f.rule in FIRST else len(FIRST), WHEN.index(f.when) if f.when else 9, f.path, f.line))
        self.facts = list(dict.fromkeys(self.facts))
        return self
