"""Python front end. Uses ast.parse, which only builds a tree and never runs anything."""
from __future__ import annotations

import ast
import re
import warnings

from . import tables
from .events import (
    DATA,
    DATE,
    DECODED,
    FIXED,
    HERE,
    LOGINS,
    LOOSE,
    MIXED,
    NOW,
    SECRET,
    UNKNOWN,
    Call,
    Source,
    Text,
    Value,
    by_date,
    concat,
    decode,
    merge,
    split_address,
    told,
    widen,
)

DECODERS = {
    "base64.b64decode": "base64", "base64.urlsafe_b64decode": "base64", "base64.standard_b64decode": "base64",
    "base64.decodebytes": "base64", "base64.b32decode": "base32", "base64.b85decode": "base85", "base64.a85decode": "?",
    "bytes.fromhex": "hex", "bytearray.fromhex": "hex", "binascii.unhexlify": "hex", "binascii.a2b_hex": "hex",
    "binascii.a2b_base64": "base64", "zlib.decompress": "zlib", "gzip.decompress": "zlib", "lzma.decompress": "?",
    "bz2.decompress": "?", "marshal.loads": "?", "urllib.parse.unquote": "url",
}
PASS = {"str", "bytes", "bytearray", "compile", "decode", "encode", "strip", "read", "load", "loads", "text", "content", "json", "getvalue",
        "splitlines", "rstrip", "lstrip", "tobytes", "format"}


class Reader(ast.NodeVisitor):
    def __init__(self, before: Reader | None = None) -> None:
        self.returns: dict[str, frozenset[str]] = dict(before.returns) if before else {}
        self.params: dict[str, list[frozenset[str]]] = dict(before.params) if before else {}
        self.out = Source()
        self.scope: list[str] = []
        self.vars: list[dict[str, Value]] = [{}]
        self.names: dict[str, str] = {}  # local name -> dotted name
        self.classes: dict[str, list[str]] = {}
        self.fields: dict[str, frozenset[str]] = dict(before.fields) if before else {}  # self.x that holds something private
        self.depth = 0
        self.steps = 0

    # -- names and values --

    @property
    def here(self) -> str:
        return self.scope[-1] if self.scope else ""

    def look(self, name: str) -> Value:
        for layer in reversed(self.vars):
            if name in layer:
                return layer[name]
        return Value(name=self.names.get(name, name))

    def dotted(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            v = self.look(node.id)
            return v.name or node.id
        if isinstance(node, ast.Attribute):
            base = self.value(node.value)
            return f"{base.name}.{node.attr}" if base.name else f"?.{node.attr}"
        return self.value(node).name

    def value(self, node: ast.expr | None) -> Value:
        """What we can tell about an expression. Also records the calls inside it, once."""
        if node is None:
            return UNKNOWN
        cached: Value | None = getattr(node, "_probe", None)
        if cached is not None:
            return cached
        self.depth += 1
        self.steps += 1
        if self.depth >= 180:
            self.out.complete = False
        try:
            v = self._value(node) if self.depth < 180 else UNKNOWN
        finally:
            self.depth -= 1
        node._probe = v  # type: ignore[attr-defined]
        return v

    def _value(self, node: ast.expr) -> Value:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                self.out.texts.append(Text(node.value, node.lineno, self.here))
                return Value(node.value)
            if isinstance(node.value, bytes):
                text = node.value.decode("latin-1")
                self.out.texts.append(Text(text, node.lineno, self.here))
                return Value(text)
            return Value(str(node.value)) if isinstance(node.value, int) else UNKNOWN
        if isinstance(node, ast.Name):
            if node.id in ("__file__", "__path__", "__package__"):
                return Value(tags=frozenset({HERE}))
            return self.look(node.id)
        if isinstance(node, ast.Attribute):
            base = self.value(node.value)
            name = f"{base.name}.{node.attr}" if base.name else ""
            if NOW in base.tags and node.attr in ("hour", "day", "month", "year"):
                return Value(tags=frozenset({DATE}))
            if isinstance(node.value, ast.Name) and node.value.id == "self" and node.attr in self.fields:  # kept by another method
                base = Value(None, base.tags | self.fields[node.attr])
            if name:
                self.out.uses.append((name, node.lineno, self.here))
            return Value(None, base.tags | tables.source_tags(name), name)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.BinOp):
            a, b = self.value(node.left), self.value(node.right)
            if isinstance(node.op, (ast.Add, ast.Div)):
                if isinstance(node.op, ast.Div):  # pathlib: folder / "file"
                    a = Value(a.text + "/", a.tags) if a.text is not None else a
                both = concat(a, b)
                if both.text is None and re.search(r"[/\\]", a.text or b.text or ""):  # home + "/.ssh/id_rsa": the known half still says a lot
                    both = Value(f"{a.text if a.text is not None else '{}'}{b.text if b.text is not None else '{}'}", both.tags, hidden=both.hidden)
                if split_address(a, b):
                    self.out.splits.append((node.lineno, self.here, both.text or ""))
                if both.text is not None and both.text not in (a.text, b.text):
                    self.out.texts.append(Text(both.text, node.lineno, self.here, both.hidden))
                return both
            if isinstance(node.op, ast.BitXor):
                return merge(a, b).tagged(MIXED)
            return merge(a, b)
        if isinstance(node, ast.JoinedStr):
            out = Value("")
            for piece in node.values:
                v = self.value(piece.value if isinstance(piece, ast.FormattedValue) else piece)
                out = concat(out, v if v.text is not None else Value("{}", v.tags))
            if out.text:
                self.out.texts.append(Text(out.text, node.lineno, self.here))
            return out
        if isinstance(node, ast.Compare):
            left = self.value(node.left)
            for op, right in zip(node.ops, node.comparators, strict=True):
                other = self.value(right)
                if by_date(left, other, 1.5e9, isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE))):
                    self.out.clock.append((node.lineno, self.here))
                left = other
            return UNKNOWN
        if isinstance(node, ast.Subscript):
            base = self.value(node.value)
            if LOGINS in base.tags and not isinstance(node.slice, ast.Slice):  # one named login, not the whole file
                base = Value(base.text, base.tags - {LOGINS}, base.name, base.hidden)
            key = node.slice
            if isinstance(key, ast.Slice):
                step = key.step
                if base.text is not None and isinstance(step, ast.UnaryOp) and not key.lower and not key.upper:
                    return Value(base.text[::-1], base.tags | {DECODED}, hidden=True)
                return Value(tags=base.tags)
            k = self.value(key)
            if base.name in ("os.environ", "os.environb"):
                return Value(tags=tables.env_name_tags(k.text or ""))
            if base.name in ("__builtins__", "sys.modules", "globals()", "vars()", "locals()") and k.text:
                return Value(name=k.text)
            return Value(None, base.tags | k.tags)
        if isinstance(node, ast.Lambda):
            self.vars.append({a.arg: UNKNOWN for a in node.args.args})
            v = self.value(node.body)
            self.vars.pop()
            return Value(tags=v.tags)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            self.vars.append({})
            tags = UNKNOWN
            for g in node.generators:
                it = self.value(g.iter)
                self.bind(g.target, Value(tags=it.tags))
                for c in g.ifs:
                    self.value(c)
                tags = merge(tags, it)
            inner = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            tags = merge(tags, *(self.value(n) for n in inner))
            self.vars.pop()
            return tags
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            vals = [self.value(e) for e in node.elts]
            m = merge(*vals)
            if vals and all(v.text is not None for v in vals) and len(vals) < 5000:
                return Value("\0".join(v.text or "" for v in vals), m.tags, "[]", any(v.hidden for v in vals))
            words = [v.text or "{}" for v in vals]
            return Value("\0".join(words), m.tags, "[]") if any(v.text for v in vals) and len(vals) < 60 else m
        if isinstance(node, ast.NamedExpr):
            v = self.value(node.value)
            self.bind(node.target, v)
            return v
        return merge(*(self.value(c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)))

    def _call(self, node: ast.Call) -> Value:
        fn = node.func
        recv = self.value(fn.value) if isinstance(fn, ast.Attribute) else UNKNOWN
        name = self.dotted(fn)
        args = [self.value(a.value if isinstance(a, ast.Starred) else a) for a in node.args]
        kwargs = {k.arg or "**": self.value(k.value) for k in node.keywords}
        method = name.rpartition(".")[2]
        everything = merge(recv, *args, *kwargs.values())

        if name in ("__import__", "importlib.import_module", "builtins.__import__") and args and args[0].text:
            self.out.imports.append((args[0].text, node.lineno, self.here))
            return Value(name=args[0].text, hidden=args[0].hidden or self.pieced(node.args[0]))
        if name in ("getattr", "builtins.getattr") and len(args) > 1 and args[1].text and args[0].name:
            return Value(name=f"{args[0].name}.{args[1].text}", tags=args[0].tags, hidden=args[0].hidden or args[1].hidden or self.pieced(node.args[1]))
        if name in ("globals", "vars", "locals") and not args:
            return Value(name=f"{name}()")
        name = name.removeprefix("builtins.").removeprefix("__builtins__.")

        call = Call(name, args, kwargs, node.lineno, self.here, recv, self.value(fn).hidden)
        # found.append(secret) makes "found" secret too
        if method in ("append", "add", "update", "extend", "insert", "setdefault", "write") and isinstance(fn, ast.Attribute) \
                and isinstance(fn.value, ast.Name) and everything.tags - recv.tags:
            self.vars[-1][fn.value.id] = Value(None, everything.tags, recv.name)
        if any(a.tags for a in args):
            self.params[method] = [told(method, t) for t in widen(self.params.get(method, []), args)]
        if method in self.returns:
            everything = everything.tagged(*self.returns[method])
        self.out.calls.append(call)
        if isinstance(fn, ast.Name) or name.startswith("self.") or name in self.classes or name.partition(".")[0] in self.classes:
            self.out.called.setdefault(self.here, set()).add(method)
        for a in [*args, *kwargs.values()]:  # functions handed over as callbacks: Thread(target=run)
            if a.name and "." not in a.name:
                self.out.called.setdefault(self.here, set()).add(a.name)

        if name in DECODERS:
            return self._decoded(decode(DECODERS[name], args[0] if args else recv), node)
        if name == "codecs.decode" and len(args) > 1:
            kind = {"rot13": "rot13", "rot_13": "rot13", "base64": "base64", "hex": "hex", "zlib": "zlib"}.get(args[1].text or "")
            return self._decoded(decode(kind, args[0]), node) if kind else Value(tags=everything.tags)
        if name == "chr" and args:
            t = args[0].text
            return Value(chr(int(t)) if t and t.isdigit() and int(t) < 0x110000 else None, args[0].tags | {MIXED}, hidden=True)
        if method == "join" and args:
            if recv.text is not None and args[0].name == "[]" and args[0].text is not None:
                text = recv.text.join(args[0].text.split("\0"))
                self.out.texts.append(Text(text, node.lineno, self.here, args[0].hidden))
                return Value(text, args[0].tags, hidden=args[0].hidden)
            if name.endswith("path.join"):
                text = "/".join(a.text if a.text is not None else "{}" for a in args)
                self.out.texts.append(Text(text, node.lineno, self.here))
                return Value(text, everything.tags)
        if name in ("os.path.expanduser", "pathlib.Path", "os.path.expandvars", "os.path.abspath") and args:
            return Value(args[0].text, everything.tags)
        if method in ("joinpath", "with_name") and args and args[0].text:
            whole = (recv.text or "{}") + "/" + args[0].text
            self.out.texts.append(Text(whole, node.lineno, self.here))
            return Value(whole, everything.tags)
        if name in ("time.time", "datetime.datetime.now", "datetime.datetime.utcnow", "datetime.datetime.today", "datetime.date.today"):
            return Value(tags=frozenset({NOW}))
        if name in ("datetime.datetime", "datetime.date") and args and (args[0].text or "").isdigit():
            return Value(tags=frozenset({FIXED}))
        if NOW in recv.tags and method in ("weekday", "isoweekday"):
            return Value(tags=frozenset({DATE}))
        if method == "get" and LOGINS in recv.tags:
            return Value(None, everything.tags - {LOGINS})
        if name in ("os.getenv", "os.environ.get", "os.environ.pop") and args:
            return Value(tags=tables.env_name_tags(args[0].text or ""))
        if method == "replace" and recv.text is not None and len(args) == 2 and None not in (args[0].text, args[1].text):
            return Value(recv.text.replace(args[0].text or "\0", args[1].text or ""), recv.tags, hidden=recv.hidden or len(recv.text) < 2000)
        if method in PASS:
            src = recv if recv.text is not None or not args else args[0]
            return Value(src.text, everything.tags | tables.source_tags(name), hidden=src.hidden)
        if method == "open" and args:
            return Value(None, everything.tags | tables.path_tags(args[0].text or recv.text or "", everything.tags), "file")
        if name in ("glob.glob", "glob.iglob") and args:
            return Value(None, everything.tags | (tables.path_tags(args[0].text or "") - {LOOSE}))
        if name in ("pkgutil.get_data", "pkg_resources.resource_string", "pkg_resources.resource_filename") and len(args) > 1:
            return Value(None, everything.tags | {DATA})
        if method in ("read_bytes", "read_text", "read_binary"):
            return Value(None, everything.tags | tables.path_tags(recv.text or (args[-1].text if args else "") or "", everything.tags))
        # An object keeps the name of what made it: requests.Session().post is still requests.
        made = name if name and not name.startswith("?") else ""
        return Value(None, everything.tags | tables.source_tags(name), made)

    @staticmethod
    def pieced(node: ast.expr) -> bool:
        """Is this name anything other than one plain string?"""
        return not isinstance(node, ast.Constant)

    def _decoded(self, v: Value, node: ast.expr) -> Value:
        if v.text and len(v.text) > 3:
            self.out.texts.append(Text(v.text, node.lineno, self.here, hidden=True))
        return v

    # -- statements --

    def bind(self, target: ast.expr, v: Value) -> None:
        if isinstance(target, ast.Name):
            old = self.vars[-1].get(target.id)
            if old is not None and old.tags - v.tags and v.text is None:
                v = Value(v.text, v.tags | old.tags, v.name, v.hidden)
            self.vars[-1][target.id] = v
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.bind(t, Value(tags=v.tags))
        elif isinstance(target, ast.Starred):
            self.bind(target.value, Value(tags=v.tags))
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            self.value(target)
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self" and v.tags & {SECRET, LOGINS}:
                self.fields[target.attr] = self.fields.get(target.attr, frozenset()) | v.tags & {SECRET, LOGINS}
                return
            if isinstance(target.value, ast.Name):  # data["x"] = secret taints data
                old = self.look(target.value.id)
                if v.tags - old.tags:
                    self.vars[-1][target.value.id] = Value(None, old.tags | v.tags, old.name)

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.out.imports.append((a.name, node.lineno, self.here))
            self.names[a.asname or a.name.partition(".")[0]] = a.name if a.asname else a.name.partition(".")[0]

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = "." * node.level + (node.module or "")
        self.out.imports.append((module, node.lineno, self.here))
        for a in node.names:
            self.names[a.asname or a.name] = f"{module}.{a.name}" if module.strip(".") else a.name
            self.out.imports.append((f"{module}.{a.name}" if module.strip(".") else module + a.name, node.lineno, self.here))  # it may be a file

    def visit_Assign(self, node: ast.Assign) -> None:
        v = self.value(node.value)
        for t in node.targets:
            self.bind(t, v)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.bind(node.target, self.value(node.value))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        old, new = self.value(node.target), self.value(node.value)
        self.bind(node.target, concat(old, new) if isinstance(node.op, ast.Add) else merge(old, new))

    def visit_For(self, node: ast.For) -> None:
        self.bind(node.target, Value(tags=self.value(node.iter).tags))
        for s in [*node.body, *node.orelse]:
            self.visit(s)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            v = self.value(item.context_expr)
            if item.optional_vars is not None:
                self.bind(item.optional_vars, v)
        for s in node.body:
            self.visit(s)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for d in node.decorator_list:
            self.value(d)
            if self.dotted(d).startswith("atexit"):
                self.out.called.setdefault(self.here, set()).add(node.name)
        self.vars[-1][node.name] = Value(name=node.name)
        self.scope.append(node.name)
        self.vars.append({a.arg: UNKNOWN for a in [*node.args.args, *node.args.kwonlyargs]})
        for a, default in zip(reversed(node.args.args), reversed(node.args.defaults), strict=False):
            self.vars[-1][a.arg] = self.value(default)
        names = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
        for arg, tags in zip(names, self.params.get(node.name, []), strict=False):
            old = self.vars[-1].get(arg, UNKNOWN)
            self.vars[-1][arg] = Value(old.text, old.tags | tags, old.name)
        for s in node.body:
            self.visit(s)
        self.vars.pop()
        self.scope.pop()

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit_Expr(self, node: ast.Expr) -> None:
        if not isinstance(node.value, ast.Constant):  # a lone string is a comment
            self.value(node.value)

    def visit_Return(self, node: ast.Return) -> None:
        v = self.value(node.value)
        if v.tags and self.here:
            self.returns[self.here] = self.returns.get(self.here, frozenset()) | told(self.here, v.tags)

    def visit_If(self, node: ast.If) -> None:
        self.value(node.test)
        main = isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"
        if main:
            self.scope.append("__main__")
        for s in node.body:
            self.visit(s)
        if main:
            self.scope.pop()
        for s in node.orelse:
            self.visit(s)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = [self.dotted(b) for b in node.bases]
        self.classes[node.name] = bases
        for s in node.body:
            self.visit(s)
        # Making an object runs __init__; setuptools runs "run" on a replaced install step.
        if any(b.rpartition(".")[2] in tables.INSTALL_STEPS for b in bases):
            self.out.called.setdefault("", set()).update({"run", "initialize_options", "finalize_options"})
        self.out.called.setdefault(node.name, set()).update({"__init__", "__new__"})

    def generic_visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.expr):
            self.value(node)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.value(child)
            else:
                self.visit(child)


def read(text: str) -> Source:
    reader = Reader()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for again in (False, True):  # the second pass knows what each local function returns and receives
                if again and not (reader.returns or reader.params):
                    break
                reader = Reader(reader if again else None)
                reader.visit(ast.parse(text))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        reader.out.parsed = False
    reader.out.steps = reader.steps * 2
    return reader.out
