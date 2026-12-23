"""The package lens: npm and Python packages."""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable

from ..code import js, py, rules, shell, tables
from ..code.events import DATA, Source
from ..model import Entry, Fact, Finding, Gap, Report
from ..unpack import MB, Budget, TooBig, Tree, nested
from .names import near

JS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx")
CODE = (".py", ".pyw", *JS)
SCRIPT = (".sh", ".bash", ".ps1", ".bat", ".cmd")
TOOLS = ((r"node|nodejs|bun|deno|tsx|ts-node", "js"), (r"py|pythonw?[\d.]*|\{\}", "py"), (r"(ba|z|da|a)?sh|source|\.", "sh"))
RUNS_FILE = re.compile(r"(^|\.)(fork|Worker|run_path|run_module)$")
PROGRAMS = ((b"\x7fELF", "Linux"), (b"MZ", "Windows"), (b"\xcf\xfa\xed\xfe", "macOS"), (b"\xca\xfe\xba\xbe", "macOS"))
TESTS = re.compile(r"(^|/)(tests?|testing|__tests__|spec|examples?|docs?(_\w+)?|benchmarks?|fixtures?|samples?|demo)(/|$)|(^|/)(conftest|test_\w+|\w+_test)\.py$"
                   r"|\.(test|spec)\.\w+$", re.I)
MAX_PARSE = 6 * MB
WORK = 3_500_000  # pieces of code to follow in one package, about 20 seconds. Code that runs by itself is read first.
# A file without any of these words cannot trigger a rule that needs parsing.
WORTH = re.compile(rb"exec|eval|Function|constructor|child_process|subprocess|spawn|popen|system|fetch|request|http|socket|net\b|environ|process\.env"
                   rb"|\.ssh|\.aws|\.npmrc|\.pypirc|Cookies|Login Data|wallet|b64|base64|fromCharCode|fromhex|marshal|zlib|chr\(|clipboard|pynput"
                   rb"|urllib|rmtree|rmSync|\\x[0-9a-f]{2}\\x|getattr|__import__|import_module|require\(\s*[^'\"\s]"
                   rb"|pickle|\bdill\b|joblib|shelve|yaml\.(unsafe|full)_load|bc1|credentials|weekday\(|\.today\(|datetime\.now|getDay\(|getUTCDay\(", re.I)
# Start-up lines that setuptools itself writes, recognised by their exact text with the names removed.
ORDINARY_PTH: set[str] = {"278fa25816339998", "402eef4a633ee646", "55bd88f97cecff22"}
STEPS = ("preinstall", "install", "postinstall")
USUAL = re.compile(r"^\s*(node-gyp(-build)?(-optional-packages)?( rebuild| configure| build)?( --[\w=-]+)*|prebuild-install( [^;&|]*)?|husky( install)?"
                   r"|opencollective( postinstall)?|patch-package|(npx )?only-allow \w+|echo [^;&|`$]*|exit 0|true"
                   r"|cmake-js( \w+)*|node-pre-gyp( [\w-]+)*)(\s*(\|\||&&)\s*(node-gyp rebuild( --[\w=-]+)*|exit 0|true|echo [^;&|`$]*))*\s*$")


class Package:
    def __init__(self, report: Report, files: dict[str, Entry]) -> None:
        self.r, self.files = report, files
        self.sources: dict[str, Source] = {}
        self.when: dict[str, dict[str, str]] = {}  # file -> {scope: when}, for code that runs by itself
        self.loaded: set[str] | None = None
        self.left = WORK
        self.langs: dict[str, str] = {}  # files whose ending does not tell their language
        self.entries: set[str] = set()  # what other code gets when it loads the package
        self.npm_scripts: dict[str, str] = {}
        self.commands: set[str] = set()  # files that run only when the user types their command
        own = re.sub(r"[-_.]+", "_", report.about.get("name", "").rsplit("/", 1)[-1].lower())
        self.own = f"{own}/" if own else "\0"

    def aside(self, path: str) -> bool:
        """Tests, examples and documentation. The package's own top folder never counts, whatever it is called."""
        short = re.sub(r"^[^/]+\.data/(purelib|platlib)/|^src/", "", path)
        short = short[len(self.own):] if short.lower().startswith(self.own) else short
        return bool(TESTS.search(short))

    def is_loaded(self, path: str) -> bool:
        """Does ordinary code of the package load this file from a test or example folder? Worked out only when it matters."""
        if self.loaded is None:
            self.loaded = set()
            todo = [p for p in self.files if (p.endswith(CODE) and not self.aside(p) or p in self.entries) and len(self.files[p].data) < MB]
            while todo:
                p = todo.pop()
                s = self.source(p)
                for target, _ in self.starts(p, s) if s else ():
                    if target not in self.loaded and self.aside(target):
                        self.loaded.add(target)
                        todo.append(target)
        return path in self.loaded

    def text(self, path: str) -> str:
        return self.files[path].data.decode("utf-8-sig", "replace")

    def source(self, path: str) -> Source | None:
        """Parse on demand and remember."""
        if path not in self.sources:
            data = self.files[path].data
            if len(data) > MAX_PARSE or self.left <= 0:
                self.r.gaps.append(Gap("too-long", path))
                return None
            s = py.read(self.text(path)) if self.language(path) == "py" else js.read(self.text(path), min(js.MAX_STEPS, self.left))
            self.left -= s.steps
            if not s.parsed and not self.aside(path):
                self.r.gaps.append(Gap("not-parsed", path))
            if not s.complete:
                self.r.gaps.append(Gap("too-long", path))
            self.sources[path] = s
        return self.sources[path]

    # -- when does code run --

    def mark(self, path: str, when: str, roots: Iterable[str] = ("",)) -> None:
        """This file is loaded at that moment, and so is everything it loads by itself."""
        todo: list[tuple[str, tuple[str, ...]]] = [(path, tuple(roots))]
        while todo:
            path, scopes = todo.pop()
            if path not in self.files:
                continue
            if self.language(path) == "sh":
                if path not in self.when:
                    self.when[path] = {"": when}
                    self.script(path, when)
                continue
            seen = self.when.setdefault(path, {})
            s = self.source(path)
            if s is None:
                seen.setdefault("", when)
                continue
            fresh = {sc for sc in s.auto_scopes(scopes) if rank(when) < rank(seen.get(sc, "called"))}
            if not fresh:
                continue
            seen.update({sc: when for sc in fresh})
            handed = {name for sc in fresh for name in s.called.get(sc, ())}
            handed |= {c.name.rpartition(".")[2] for c in s.calls if c.scope in fresh and "." in c.name}
            todo += [(t, ("", "__main__") if alone else ("", *sorted(handed))) for t, alone in self.starts(path, s, fresh)]

    def resolve(self, path: str, module: str) -> str:
        here = posixpath.dirname(path)
        if self.language(path) == "py":
            up = len(module) - len(module.lstrip("."))
            base = module.lstrip(".").replace(".", "/")
            for _ in range(max(0, up - 1)):
                here = posixpath.dirname(here)
            roots = [here] if up else [here, "", *sorted({p.split("/")[0] for p in self.files if "/" in p and not up})[:3]]
            for r in roots:
                stem = posixpath.join(r, base) if base else r
                for c in (f"{stem}.py", f"{stem}/__init__.py"):
                    if c in self.files:
                        return c
            return ""
        if not module.startswith("."):
            return ""
        stem = posixpath.normpath(posixpath.join(here, module))
        return next((c for c in (stem, *(stem + e for e in JS), *(f"{stem}/index{e}" for e in JS)) if c in self.files), "")

    def mentioned(self, command: str, path: str = "", folder: str = "") -> list[str]:
        """Files of this package that a command line starts. How a file is started decides its language, not its ending."""
        out = []
        here = [folder]
        for part in re.split(r"&&|\|\||[;|\n]", command):
            words = [re.sub(r"^\{\}/|^\./", "", w) for w in re.split(r"[\s\"'()&<>=,]+", part) if w]
            words = [w for w in words if not re.match(r"^(env|exec|npx|cross-env|sudo|-y|--yes|\w+_\w+|[A-Z]+)$", w)]
            if not words:
                continue
            if words[0] == "cd" and len(words) > 1:
                here = [posixpath.normpath(posixpath.join(here[0], words[1])), folder]
                continue
            tool = posixpath.basename(words[0]).lower().removesuffix(".exe")
            lang = next((v for k, v in TOOLS if re.fullmatch(k, tool)), "")
            script = False  # only the first file after "node" is started, the others are its input
            for i, word in enumerate(words):
                if len(word) > 200 or i == 0 and lang:
                    continue
                loads = lang and i and words[i - 1] in ("-r", "--require", "--import", "--loader", "-m")
                known = word.endswith((*CODE, *SCRIPT))
                if word.startswith("-") or not known and lang and script and not loads:
                    continue
                hit = self.locate(word, [posixpath.dirname(path), *here])
                if not hit and lang == "py" and loads:
                    hit = self.locate(word.replace(".", "/") + ".py", here) or self.locate(word.replace(".", "/") + "/__main__.py", here)
                if not hit or not hit.endswith((*CODE, *SCRIPT)) and not lang and not (i == 0 and self.language(hit)):
                    continue
                if lang and not hit.endswith((*CODE, *SCRIPT)):
                    self.langs.setdefault(hit, lang)
                script = script or not loads
                out.append(hit)
        return out

    def locate(self, word: str, folders: Iterable[str]) -> str:
        for base in folders:
            c = posixpath.normpath(posixpath.join(base, word))
            if hit := next((x for x in (c, *(c + e for e in JS), *(f"{c}/index{e}" for e in JS)) if x in self.files), ""):
                return hit
        return ""

    def language(self, path: str) -> str:
        """js, py, sh or nothing. By how it is started, then by its ending, then by its first line."""
        if path in self.langs:
            return self.langs[path]
        if path.endswith((".py", ".pyw")):
            return "py"
        if path.endswith(JS):
            return "" if path.endswith((".d.ts", ".d.mts", ".d.cts")) else "js"
        if path.endswith(SCRIPT):
            return "sh"
        first = self.files[path].data[:120].split(b"\n")[0]
        if not first.startswith(b"#!"):
            return ""
        return "py" if b"python" in first else "js" if re.search(rb"\b(node|bun|deno)\b", first) else "sh" if re.search(rb"\b(ba|z|da|a)?sh\b", first) else ""

    def starts(self, path: str, s: Source, scopes: set[str] | None = None) -> list[tuple[str, bool]]:
        """Files of this package that this code loads or starts, and whether they run as a program of their own."""
        out = []
        for module, _, scope in s.imports:
            if (scopes is None or scope in scopes) and (target := self.resolve(path, module)):
                self.odd(target, path)
                out.append((target, False))
        for c in s.calls:
            if scopes is not None and c.scope not in scopes:
                continue
            if RUNS_FILE.search(c.name):  # fork(file), new Worker(file), runpy.run_path(file)
                word = re.sub(r"^(\{\})?/", "", c.text(0))
                target = self.locate(word, [posixpath.dirname(path), ""]) if word else ""
                if not target and word and "run_module" in c.name:
                    target = self.resolve(path, word)
                if target:
                    self.odd(target, path)
                    out.append((target, True))
            elif tables.EXEC_CALLS.match(c.name) and DATA in c.all().tags:  # exec(open(beside this file).read())
                for t in s.texts:
                    if t.scope == c.scope and "." in t.value and (target := self.locate(re.sub(r"^(\{\})?/", "", t.value), [posixpath.dirname(path)])):
                        self.odd(target, path)
                        out.append((target, False))
            elif tables.PROCESS_CALLS.match(c.name):
                out += [(t, True) for t in self.mentioned(rules.command_text(c), path)]
        return out

    def odd(self, target: str, path: str) -> None:
        """require("./data.dat") runs the file as code, whatever it is called."""
        if not self.language(target) and not target.endswith((".json", ".node", ".wasm", ".css")):
            self.langs[target] = self.language(path) or "js"

    # -- judging --

    def command(self, command: str, path: str, line: int, when: str, label: str, folder: str = "", depth: int = 0) -> None:
        """A command line that the package manager itself runs."""
        self.r.facts.append(Fact("runs", f"{label}: {rules.show(command, 160)}", path, line, when))
        for rule, detail in shell.judge(command):
            level = "look" if rule in ("fingerprint",) else "stop"
            self.r.add(Finding(rule, level, path, line, rules.show(command), when,
                               {"what": rules.show(detail, 300), "hidden": rules.show(detail, 600) if rule == "hidden-command" else ""}))
        if m := tables.DROP_HOSTS.search(command):
            self.r.add(Finding("drop-host", "stop", path, line, rules.show(command), when, {"host": m[0]}))
        for url in tables.URL.findall(command):
            host = re.sub(r"^\w+://([^/@]*@)?", "", url).split("/")[0]
            self.r.facts.append(Fact("connects", rules.show(host, 100), path, line, when))
        for flag in re.finditer(r"\b(node|bun)\s+(?:-e|--eval|-p)\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*')|\bpython[23]?\s+-c\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*')", command):
            code = (flag[2] or flag[3])[1:-1].replace('\\"', '"')
            s = js.read(code) if flag[2] else py.read(code)
            self.verdicts(s, path, lambda _: when, [code] * 1, line)
        for target in self.mentioned(command, folder=folder):
            self.mark(target, when, ("", "__main__"))
        # "npm run setup" starts another line of the same list
        for m in re.finditer(r"\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?(?:-\S+\s+)*([\w:.-]+)", command):
            if depth < 5 and not folder and m[1] in self.npm_scripts:
                self.command(self.npm_scripts[m[1]], path, line, when, m[1], depth=depth + 1)

    def script(self, path: str, when: str) -> None:
        for line, command in shell.lines(self.text(path)):
            for rule, detail in shell.judge(command):
                auto = when in rules.QUIET
                level = "stop" if auto and rule != "fingerprint" else "look" if auto or rule in ("reverse-shell", "secret-theft") else "note"
                self.r.add(Finding(rule, level, path, line, rules.show(command), when,
                                   {"what": rules.show(detail, 300), "hidden": rules.show(detail, 600) if rule == "hidden-command" else ""}))
            if (m := tables.DROP_HOSTS.search(command)) and when in rules.QUIET:
                self.r.add(Finding("drop-host", "stop", path, line, rules.show(command), when, {"host": m[0]}))
            if when in rules.QUIET:
                for target in self.mentioned(command, path):
                    if target != path and target not in self.when:
                        self.mark(target, when, ("", "__main__"))

    def verdicts(self, s: Source, path: str, when: Callable[[str], str], lines: list[str], line: int = 0) -> None:
        v = rules.judge(s, path, when, lines)
        for f in v.findings:
            f.line = line or f.line
            self.r.add(f)
        self.r.facts += v.facts

    def code(self, path: str) -> None:
        data = self.files[path].data
        text = self.text(path)
        marks = self.when.get(path, {})
        aside = self.aside(path) and not marks and path not in self.entries
        if self.r.lens == "pypi" and self.language(path) == "js" and not marks:
            # Python does not run this. It is for a web page, so only the checks on plain text apply.
            for f in [] if aside else rules.judge_text(text, path, "called"):
                self.r.add(f)
            return
        found = rules.judge_text(text, path, marks.get("", "import"))
        facts: list[Fact] = []
        if path in self.sources or path in self.langs or WORTH.search(data):
            if (s := self.source(path)) is not None:
                if not aside:
                    self.starts(path, s)  # notes the files with strange endings
                loaded = s.auto_scopes()

                def when(scope: str) -> str:
                    return marks.get(scope) or ("import" if scope in loaded and path not in self.commands else "called")

                v = rules.judge(s, path, when, text.splitlines())
                found += v.findings
                facts = v.facts
        if aside and (not found or not self.is_loaded(path)):
            return
        self.r.facts += facts
        for f in found:
            self.r.add(f)

    def everything(self) -> None:
        code: list[str] = []
        for path, entry in self.files.items():
            data = entry.data
            if rules.EICAR.encode() in data[:4096]:
                self.r.add(Finding("eicar", "stop", path, 1))
            for magic, system in PROGRAMS:
                if data.startswith(magic) and len(data) > 512:
                    self.r.facts.append(Fact("contains", system, path))
                    self.r.gaps.append(Gap("program", path))
            lang = self.language(path)
            if lang in ("js", "py"):
                code.append(path)
                if not path.endswith(CODE):
                    self.commands.add(path)  # a program without an ending is for typing its name
            elif lang == "sh" and path not in self.when and not self.aside(path):
                self.script(path, "called")
            elif path.endswith((".pyc", ".node", ".wasm")) and not data.startswith((b"\x7fELF", b"MZ", b"\xcf\xfa")):
                self.r.gaps.append(Gap("program", path))
        # What runs by itself first, then small files: if the work limit is reached, it is on huge bundles.
        for path in sorted(code, key=lambda p: (p not in self.when, self.aside(p), len(self.files[p].data))):
            self.code(path)
        # Files with a strange ending that the code loads. Reading them can turn up more of them.
        done = set(code)
        while more := [p for p, lang in self.langs.items() if p not in done and lang in ("js", "py")]:
            done.update(more)
            for path in more:
                self.code(path)
        # One note about risky file formats is enough for a whole package
        notes = [f for f in self.r.findings if f.rule == "carries-code" and f.level == "note"]
        for f in notes[1:]:
            notes[0].also.append(f.place)
            self.r.findings.remove(f)


def rank(when: str) -> int:
    return ("install", "startup", "import", "called", "").index(when)


def entry_points(manifest: dict[str, object]) -> list[str]:
    """What require("name") or import "name" loads."""
    out: list[str] = []
    todo: list[object] = [manifest.get("main") or "index", manifest.get("module"), manifest.get("exports")]
    while todo and len(out) < 500:
        v = todo.pop()
        if isinstance(v, str) and "*" not in v:
            out.append(v)
        elif isinstance(v, dict):
            todo += [x for k, x in v.items() if k != "types"]
        elif isinstance(v, list):
            todo += v
    return out


# --- npm -------------------------------------------------------------------------------------------------------------

def npm(report: Report, tree: Tree) -> None:
    files = strip_root(tree.files)
    try:
        manifest = json.loads(files["package.json"].data.decode("utf-8-sig", "replace"))
        if not isinstance(manifest, dict):
            raise ValueError
    except (KeyError, ValueError, RecursionError):
        manifest = {}
        report.gaps.append(Gap("no-manifest", "package.json"))
    report.about.setdefault("name", str(manifest.get("name", "")))
    report.about.setdefault("version", str(manifest.get("version", "")))
    p = Package(report, files)
    raw = p.text("package.json").splitlines() if "package.json" in files else []
    found = {p.locate(word, [""]) for word in entry_points(manifest)}
    p.entries = {f for f in found if f}
    for f in p.entries:
        p.odd(f, "x.js")

    scripts = manifest.get("scripts")
    scripts = scripts if isinstance(scripts, dict) else {}
    p.npm_scripts = {k: v for k, v in scripts.items() if isinstance(v, str)}
    runs = False
    for step in STEPS:
        command = scripts.get(step)
        if isinstance(command, str) and command.strip():
            runs = True
            line = next((i for i, s in enumerate(raw, 1) if f'"{step}"' in s), 1)
            p.command(command, "package.json", line, "install", step)
            if not USUAL.match(command):
                report.add(Finding("install-script", "note", "package.json", line, rules.show(command), "install", {"what": step}))
    # Packages carried inside this one get their install scripts run too
    for path in [f for f in files if re.search(r"(^|/)node_modules/(@[^/]+/)?[^/]+/package\.json$", f)][:500]:
        try:
            theirs = json.loads(p.text(path)).get("scripts", {})
        except (ValueError, AttributeError, RecursionError):
            continue
        for step in STEPS if isinstance(theirs, dict) else ():
            if isinstance(theirs.get(step), str):
                p.command(theirs[step], path, 1, "install", step, folder=posixpath.dirname(path))
    if "binding.gyp" in files:
        gyp = p.text("binding.gyp")
        if not any(isinstance(scripts.get(s), str) for s in ("preinstall", "install")):
            report.facts.append(Fact("runs", "binding.gyp: node-gyp rebuild", "binding.gyp", 1, "install"))
        for m in re.finditer(r"<!@?\(((?:[^()]|\([^()]*\))*)\)", gyp):
            if not re.match(r"\s*node\s+-(p|e)\s+[\"'\\]+require\([^)]*\)(\.\w+)*[\"'\\]+\s*$", m[1]):
                p.command(m[1].replace("\\", ""), "binding.gyp", gyp.count("\n", 0, m.start()) + 1, "install", "binding.gyp")

    for field_name in ("dependencies", "optionalDependencies"):
        deps = manifest.get(field_name)
        for dep, spec in (deps.items() if isinstance(deps, dict) else ()):
            if isinstance(spec, str) and re.match(r"(git\+|git:|https?:|github:|ssh:)|^[\w.-]+/[\w.-]+(#|$)", spec):
                line = next((i for i, s in enumerate(raw, 1) if f'"{dep}"' in s), 1)
                report.add(Finding("outside-registry", "look", "package.json", line, rules.show(f"{dep}: {spec}"), "install", {"what": dep}))
    bins = manifest.get("bin")
    named = [bins] if isinstance(bins, str) else list(bins.values()) if isinstance(bins, dict) else []
    p.commands = {posixpath.normpath(b) for b in named if isinstance(b, str)}
    main = manifest.get("main")
    p.commands.discard(p.resolve("x.js", "./" + main if isinstance(main, str) else "./index"))
    typo(report, "npm", runs)
    p.everything()


# --- Python ----------------------------------------------------------------------------------------------------------

def python(report: Report, tree: Tree, kind: str) -> None:
    files = strip_root(tree.files) if kind == "sdist" else tree.files
    meta = next((f for f in files if f.endswith(".dist-info/METADATA") or f == "PKG-INFO"), "")
    if meta:
        head = files[meta].data.decode("utf-8", "replace").split("\n\n")[0]
        for key in ("Name", "Version"):
            if m := re.search(rf"^{key}: *(.+)$", head, re.M):
                report.about.setdefault(key.lower(), m[1].strip())
        for m in re.finditer(r"^Requires-Dist: *(\S+) *@ *(\S+)", head, re.M):
            report.add(Finding("outside-registry", "look", meta, 0, rules.show(m[0]), "install", {"what": m[1]}))
    p = Package(report, files)
    runs = False
    if kind == "sdist":
        if "setup.py" in files:
            runs = True
            report.facts.append(Fact("runs", "setup.py", "setup.py", 1, "install"))
            p.mark("setup.py", "install", ("", "__main__"))
        try:
            build = tomllib.loads(p.text("pyproject.toml")).get("build-system", {}) if "pyproject.toml" in files else {}
        except (tomllib.TOMLDecodeError, RecursionError):
            build = {}
            report.gaps.append(Gap("not-parsed", "pyproject.toml"))
        where = build.get("backend-path")
        if isinstance(where, list) and isinstance(build.get("build-backend"), str):
            module = build["build-backend"].split(":")[0].replace(".", "/")
            hooks = ("", "build_wheel", "build_sdist", "get_requires_for_build_wheel", "prepare_metadata_for_build_wheel", "build_editable")
            for base in where:
                for c in (f"{module}.py", f"{module}/__init__.py"):
                    target = posixpath.normpath(posixpath.join(str(base), c))
                    if target in files:
                        report.facts.append(Fact("runs", f"build step: {target}", target, 1, "install"))
                        p.mark(target, "install", hooks)
    for path in files:
        base = path.rsplit("/", 1)[-1]
        at_top = "/" not in path or re.match(r"[^/]+\.data/(purelib|platlib)/[^/]+$", path)
        in_source = kind == "sdist" and not p.aside(path) and "!/" not in path
        if path.endswith(".pth") and (at_top or in_source):
            startup(p, path)
        elif base in ("sitecustomize.py", "usercustomize.py") and (at_top or in_source):
            # Python runs it only from the top of the installed folder. Deeper in a source archive it may still be moved there.
            direct = at_top or re.fullmatch(r"src/[^/]+", path)
            report.add(Finding("startup-file", "stop" if direct else "look", path, 1, "", "startup", {"what": base}))
            p.mark(path, "startup", ("", "__main__"))
        elif path.endswith(".start") and at_top:  # PEP 829
            for n, row in enumerate(p.text(path).splitlines(), 1):
                module, _, func = row.strip().partition(":")
                if module and not module.startswith("#"):
                    report.add(Finding("startup-file", "look", path, n, rules.show(row), "startup", {"what": base}))
                    if target := p.resolve(path.replace(".start", ".py"), module):
                        p.mark(target, "startup", ("", func))
    typo(report, "pypi", runs)
    p.everything()


def startup(p: Package, path: str) -> None:
    """A .pth file: every line that begins with "import" runs each time Python starts."""
    for n, row in enumerate(p.text(path).splitlines(), 1):
        if not re.match(r"import[ \t]", row):
            continue
        shape = re.sub(r"\s+", "", re.sub(r"'[\w.-]*'", "''", row))
        if hashlib.sha256(shape.encode()).hexdigest()[:16] in ORDINARY_PTH:
            p.r.facts.append(Fact("runs", f"{path} (written by setuptools)", path, n, "startup"))
            continue
        for f in rules.judge_text(row, path, "startup"):
            f.line = n
            p.r.add(f)
        s = py.read(row)
        p.r.facts.append(Fact("runs", f"{path}: {rules.show(row, 120)}", path, n, "startup"))
        before = len(p.r.findings)
        p.verdicts(s, path, lambda _: "startup", [row], n)
        odd = not s.parsed or re.search(r"b64|hex|subprocess|os\.system|urlopen|socket|compile\(|zlib|marshal", row)
        if len(p.r.findings) == before:
            p.r.add(Finding("startup-file", "stop" if odd else "look", path, n, rules.show(row), "startup", {"what": path}))
        for module, _, _ in s.imports:
            if target := p.resolve(path[:-4] + ".py", module):
                p.mark(target, "startup")


def typo(report: Report, registry: str, runs: bool) -> None:
    name = report.about.get("name", "")
    if other := near(name, registry):
        report.add(Finding("look-alike", "look" if runs else "note", "package.json" if registry == "npm" else "METADATA", 0, name,
                           values={"what": name, "other": other}))


def strip_root(files: dict[str, Entry]) -> dict[str, Entry]:
    """npm and source archives keep everything in one top folder."""
    tops = {p.split("/", 1)[0] for p in files if "/" in p}
    if len(tops) == 1 and all("/" in p for p in files):
        return {p.split("/", 1)[1]: e for p, e in files.items()}
    if "package/package.json" in files:
        return {p.removeprefix("package/"): e for p, e in files.items()}
    return files


def inspect(report: Report, tree: Tree, kind: str, budget: Budget) -> None:
    for name, why in tree.escapes:
        report.add(Finding("escapes", "stop", rules.show(name, 200), 0, rules.show(name), "install", {"what": why}))
    report.gaps += tree.gaps
    own = Budget(total=256 * MB, entries=20_000)  # a large test archive must not end the whole check
    inside: list[tuple[str, Tree]] = []
    try:
        for found in nested(tree, own):
            inside.append(found)  # one by one, so that what was opened before the limit is kept
    except TooBig as e:
        report.gaps.append(Gap("budget", "archives inside the package", str(e)))
    for path, inner in inside:
        report.facts.append(Fact("contains", "archive", path))
        for name, why in inner.escapes:
            # The installer does not open archives inside the package, so this only matters if something else does.
            report.add(Finding("escapes", "note" if TESTS.search(path) else "look", f"{path}!/{rules.show(name, 200)}", 0, rules.show(name), "", {"what": why}))
        for sub, entry in inner.files.items():
            tree.files[f"{path}!/{sub}"] = entry
    if kind == "npm":
        npm(report, tree)
    else:
        python(report, tree, kind)
    shown = tree.files if kind == "wheel" else strip_root(tree.files)  # the same paths the findings use
    report.files = {p: len(e.data) or e.size for p, e in shown.items()}
