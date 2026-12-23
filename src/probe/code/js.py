"""JavaScript front end, on top of the tree-sitter parser. Parsing only builds a tree and never runs anything."""
from __future__ import annotations

import re

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from . import tables
from .events import (
    DATE,
    DECODED,
    ENV,
    FIXED,
    HERE,
    LOGINS,
    MIXED,
    NOW,
    TIME,
    TYPED,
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

LANG = Language(tree_sitter_javascript.language())
FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function",
             "generator_function_declaration", "function"}
ESCAPE = re.compile(r"\\(u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|\r?\n|.)", re.S)
# Property names that still mean the whole environment: info.env, data.body
WHOLE = re.compile(r"(?i)^(env\w*|environ\w*|vars|data|body|payload|info|result|value|all|\w*[eE]nv|forEach|map|filter|reduce|join|toString|entries|then)$")
# Methods of texts, lists and streams: the result still holds what the object held
KEEPS = re.compile(r"^(slice|substr|substring|split|replace|replaceAll|trim\w*|to[A-Z]\w*|concat|pad\w+|repeat|normalize|keys|values|sort|reverse|flat|flatMap|find\w*"
                   r"|at|shift|pop|push|splice|some|every|catch|finally|json|text|buffer|arrayBuffer|blob|end|write|send|pipe|encode|update|digest|final|read\w{0,4}|get\w{0,3}|next)$")
COMPARE = {"==", "===", "!=", "!==", "<", ">", "<=", ">="}
DATE_PART = re.compile(r"^get(UTC)?(Day|Date|Month|FullYear|Hours)$")
MAX_STEPS = 700_000  # pieces of syntax to follow in one file, a few seconds of work
SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def unescape(raw: str) -> str:
    def one(m: re.Match[str]) -> str:
        code = m[2] or m[3] or m[4]
        if code:
            n = int(code, 16)
            return chr(n) if n < 0x110000 else ""
        return "" if m[1] in ("\n", "\r\n") else SIMPLE.get(m[1], m[1])
    return ESCAPE.sub(one, raw) if "\\" in raw else raw


class Reader:
    def __init__(self, before: Reader | None = None) -> None:
        self.returns: dict[str, frozenset[str]] = dict(before.returns) if before else {}
        self.params: dict[str, list[frozenset[str]]] = dict(before.params) if before else {}
        self.out = Source()
        self.scope: list[str] = []
        self.vars: list[dict[str, Value]] = [{}]
        self.known: dict[int, Value] = {}
        self.bodies: dict[str, tuple[list[str], Node]] = dict(before.bodies) if before else {}
        self.depth = 0
        self.steps = 0
        self.limit = MAX_STEPS
        self.deep = False

    @property
    def here(self) -> str:
        return self.scope[-1] if self.scope else ""

    def look(self, name: str) -> Value:
        for layer in reversed(self.vars):
            if name in layer:
                return layer[name]
        return Value(name=f"~{name}" if name in tables.MODULES else name)

    def put(self, name: str, v: Value, declare: bool) -> None:
        if not declare:
            for layer in reversed(self.vars):
                if name in layer:
                    old = layer[name]
                    layer[name] = Value(v.text, v.tags | old.tags, v.name, v.hidden)
                    return
        self.vars[-1][name] = v

    @staticmethod
    def src(node: Node) -> str:
        return (node.text or b"").decode("utf-8", "replace")

    def value(self, node: Node | None) -> Value:
        if node is None:
            return UNKNOWN
        if node.id in self.known:
            return self.known[node.id]
        self.depth += 1
        self.steps += 1
        if self.steps > self.limit:
            self.out.complete = False
        if self.depth >= 220:
            self.deep = True
        try:
            v = self._value(node) if self.depth < 220 and self.out.complete else UNKNOWN
        finally:
            self.depth -= 1
        self.known[node.id] = v
        return v

    def text(self, s: str, node: Node, hidden: bool = False) -> None:
        self.out.texts.append(Text(s, node.start_point[0] + 1, self.here, hidden))

    def _value(self, node: Node) -> Value:
        kind = node.type
        if kind in ("identifier", "shorthand_property_identifier"):
            name = self.src(node)
            return Value(tags=frozenset({HERE})) if name in ("__dirname", "__filename") else self.look(name)
        if kind == "meta_property":
            return Value(tags=frozenset({HERE}))
        if kind == "string":
            raw = self.src(node)[1:-1]
            s = unescape(raw)
            # "\x72\x65..." everywhere is a disguise; one escaped accent is not.
            hidden = len(s) > 5 and raw.count("\\x") + raw.count("\\u") > len(s) * 0.8 and s.isascii()
            self.text(s, node, hidden)
            return Value(s, hidden=hidden)
        if kind == "number":
            return Value(self.src(node))
        if kind == "template_string":
            out, end = Value(""), node.start_byte + 1
            body = node.text or b""
            for c in node.named_children:
                if c.type == "template_substitution":
                    out = concat(out, Value(unescape(body[end - node.start_byte:c.start_byte - node.start_byte].decode("utf-8", "replace"))))
                    v = self.value(c.named_children[0]) if c.named_children else UNKNOWN
                    out = concat(out, v if v.text is not None else Value("{}", v.tags))
                    end = c.end_byte
            out = concat(out, Value(unescape(body[end - node.start_byte:-1].decode("utf-8", "replace"))))
            if out.text:
                self.text(out.text, node)
            return out
        if kind == "call_expression" or kind == "new_expression":
            return self._call(node)
        if kind == "member_expression":
            base = self.value(node.child_by_field_name("object"))
            prop = self.src(node.child_by_field_name("property") or node)
            return self._member(base, prop, node)
        if kind == "subscript_expression":
            base, key = self.value(node.child_by_field_name("object")), self.value(node.child_by_field_name("index"))
            if key.text and base.name and base.name != "[]" and not key.text.isdigit():
                index = node.child_by_field_name("index")
                v = self._member(base, key.text, node)
                return v if index is not None and index.type == "string" and not key.hidden else Value(v.text, v.tags, v.name, True)
            if base.name == "[]" and base.text is not None and key.text and key.text.isdigit():
                items = base.text.split("\0")
                return Value(items[int(key.text)] if int(key.text) < len(items) else None, base.tags)
            return merge(base, key)
        if kind == "binary_expression":
            a, b = self.value(node.child_by_field_name("left")), self.value(node.child_by_field_name("right"))
            op = self.src(node.child_by_field_name("operator") or node)
            if op in COMPARE:
                if by_date(a, b, 1e12, "=" not in op or op in ("<=", ">=")):
                    self.out.clock.append((node.start_point[0] + 1, self.here))
                return UNKNOWN if not a.tags and not b.tags else merge(a, b)
            if op == "+":
                both = concat(a, b)
                if both.text is None and re.search(r"[/\\]", a.text or b.text or ""):  # os.homedir() + "/.ssh/id_rsa": the known half still says a lot
                    both = Value(f"{a.text if a.text is not None else '{}'}{b.text if b.text is not None else '{}'}", both.tags, hidden=both.hidden)
                if split_address(a, b):
                    self.out.splits.append((node.start_point[0] + 1, self.here, both.text or ""))
                if both.text is not None and both.text not in (a.text, b.text) and len(both.text) > 3:
                    self.text(both.text, node, both.hidden)
                return both
            if op == "^":
                return merge(a, b).tagged(MIXED)
            if op in ("||", "??", "&&"):
                return a if a.text or a.name else Value(b.text, a.tags | b.tags, b.name)
            return merge(a, b)
        if kind == "array":
            vals = [self.value(c) for c in node.named_children if c.type != "comment"]
            m = merge(*vals)
            if vals and len(vals) < 5000 and any(v.text is not None for v in vals):
                return Value("\0".join(v.text if v.text is not None else "{}" for v in vals), m.tags, "[]")
            return m
        if kind == "assignment_expression":
            v = self.value(node.child_by_field_name("right"))
            left = node.child_by_field_name("left")
            if left is not None:
                self.bind(left, v, False)
            return v
        if kind == "augmented_assignment_expression":
            left = node.child_by_field_name("left")
            v = concat(self.value(left), self.value(node.child_by_field_name("right")))
            if left is not None:
                self.bind(left, v, False)
            return v
        if kind in FUNCTIONS:
            self.function(node, UNKNOWN, run=False)
            return UNKNOWN
        if kind in ("parenthesized_expression", "await_expression", "sequence_expression", "spread_element", "yield_expression",
                    "expression_statement"):
            last = UNKNOWN
            for c in node.named_children:
                last = self.value(c)
            return last
        if kind == "ternary_expression":
            self.value(node.child_by_field_name("condition"))
            a, b = self.value(node.child_by_field_name("consequence")), self.value(node.child_by_field_name("alternative"))
            return Value(a.text if a.text is not None else b.text, a.tags | b.tags, a.name or b.name)
        if kind == "object":
            out = UNKNOWN
            for c in node.named_children:
                if c.type == "pair":
                    val = c.child_by_field_name("value")
                    out = merge(out, self.value(val))
                else:
                    out = merge(out, self.value(c))
            return out
        if kind in ("comment", "regex", "property_identifier"):
            return UNKNOWN
        return merge(*(self.value(c) for c in node.named_children)) if node.named_child_count else UNKNOWN

    def _member(self, base: Value, prop: str, node: Node) -> Value:
        if base.name in ("process.env", "global.process.env", "globalThis.process.env"):
            self.out.uses.append((f"process.env.{prop}", node.start_point[0] + 1, self.here))
            return Value(tags=tables.env_name_tags(prop))
        if base.name in ("global", "globalThis", "window", "self", "module"):
            return Value(name=prop)
        if prop == "default" and base.name in tables.MODULES:
            return base
        if LOGINS in base.tags and not WHOLE.match(prop) and not KEEPS.match(prop):
            return Value(None, base.tags - {LOGINS}, f"{base.name or '?'}.{prop}")
        if ENV in base.tags and not WHOLE.match(prop):  # one named field of it, not all of it
            return Value(None, base.tags - {ENV} | tables.env_name_tags(prop), f"{base.name or '?'}.{prop}")
        if DATE in base.tags:  # nothing about a date is itself a date
            base = Value(base.text, base.tags - TIME, base.name, base.hidden)
        if prop in ("value", "elements") and not base.name.startswith(("process", "Object")):
            return Value(None, base.tags | {TYPED})
        name = f"{base.name}.{prop}" if base.name else f"?.{prop}"
        if base.name:
            self.out.uses.append((name, node.start_point[0] + 1, self.here))
        return Value(None, base.tags | tables.source_tags(name), name, base.hidden)

    def _call(self, node: Node) -> Value:
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        args_node = node.child_by_field_name("arguments")
        line = node.start_point[0] + 1
        inner = fn
        while inner is not None and inner.type == "parenthesized_expression" and inner.named_child_count == 1:
            inner = inner.named_children[0]
        arg_nodes = [c for c in args_node.named_children if c.type != "comment"] if args_node is not None \
            and args_node.type == "arguments" else []
        if inner is not None and inner.type in FUNCTIONS:  # (function () { ... })()
            args = [self.value(a) for a in arg_nodes]
            return self.function(inner, merge(*args), run=True, given=args)
        recv = UNKNOWN
        if fn is not None and fn.type in ("member_expression", "subscript_expression"):
            recv = self.value(fn.child_by_field_name("object"))
        target = self.value(fn) if fn is not None else UNKNOWN
        name = "import" if fn is not None and fn.type == "import" else target.name.removeprefix("node:")
        method = name.rpartition(".")[2]
        how = method
        if method in ("call", "apply", "bind") and name.count(".") >= 1:
            name = name.rpartition(".")[0]
            method = name.rpartition(".")[2]

        plain = [a for a in arg_nodes if a.type not in FUNCTIONS]
        values = {a.id: self.value(a) for a in plain}
        if ENV in recv.tags and method and not WHOLE.match(method) and not KEEPS.match(method):  # info.readVersion(): its own answer, not all of info
            recv = Value(recv.text, recv.tags - {ENV}, recv.name, recv.hidden)
        given = merge(recv, *values.values())
        source = tables.source_tags(name)
        # Functions passed to a call run with what that call produces: get(url, r => ...), promise.then(r => ...)
        returned = UNKNOWN
        for a in arg_nodes:
            if a.type in FUNCTIONS:
                module = recv.name if method == "then" and recv.name in tables.MODULES else ""  # import("https").then(m => ...)
                returned = merge(returned, self.function(a, Value(tags=given.tags | source, name=module), run=True))
        args = [values.get(a.id, UNKNOWN) for a in arg_nodes]
        if how == "call" and method != "call":
            args = args[1:]
        elif how == "apply" and method != "apply" and len(args) > 1:
            packed = args[1]
            args = [Value(x, packed.tags) for x in packed.text.split("\0")] if packed.name == "[]" and packed.text is not None else [packed]

        if name in ("require", "module.require", "process.mainModule.require", "import") and args and args[0].text:
            module = args[0].text.removeprefix("node:")
            self.out.imports.append((module, line, self.here))
            if module.endswith(".json"):
                return Value(tags=tables.path_tags(module, frozenset({HERE})))
            return Value(name=module, hidden=args[0].hidden or arg_nodes[0].type != "string")
        if name in ("Reflect.get",) and len(args) > 1 and args[1].text:
            return self._member(args[0], args[1].text, node)

        self.out.calls.append(Call(name, args, {}, line, self.here, recv, target.hidden))
        if method in ("push", "append", "set", "unshift") and fn is not None and given.tags - recv.tags:
            obj = fn.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                self.put(self.src(obj), Value(None, given.tags, recv.name), False)
        local = self.src(fn) if fn is not None and fn.type == "identifier" else method if name.startswith("this.") else ""
        if local:
            if any(a.tags for a in args):
                self.params[local] = [told(local, t) for t in widen(self.params.get(local, []), args)]
            if any(ENV in a.tags for a in args) and not any(ENV in a.tags and not self.picks(local, i) for i, a in enumerate(args)):
                given = Value(given.text, given.tags - {ENV}, given.name, given.hidden)
            given = given.tagged(*self.returns.get(local, ()))
            self.out.called.setdefault(self.here, set()).add(local)
        for a, v in zip(arg_nodes, args, strict=False):
            if a.type == "identifier" and v.name == self.src(a):
                self.out.called.setdefault(self.here, set()).add(v.name)

        got = merge(given, returned)
        if name in ("atob", "Buffer.atob"):
            return self._decoded(decode("base64", args[0] if args else UNKNOWN), node)
        if name in ("Buffer.from", "Buffer", "buffer.Buffer.from") and args:
            enc = args[1].text if len(args) > 1 else None
            if enc in ("base64", "hex", "base64url"):
                return self._decoded(decode("hex" if enc == "hex" else "base64", args[0]), node)
            if args[0].name == "[]" and args[0].text:
                return self._decoded(self._chars(args[0].text.split("\0"), got.tags | {DECODED}), node)
            return Value(args[0].text, got.tags, hidden=args[0].hidden)
        if name in ("String.fromCharCode", "String.fromCodePoint"):
            items = [v.text or "" for v in args]
            if len(args) == 1 and args[0].name == "[]":
                items = (args[0].text or "").split("\0")
            return self._decoded(self._chars(items, got.tags), node)
        if name in ("unescape", "decodeURIComponent", "decodeURI") and args:
            v = decode("url", args[0])
            return v if name == "unescape" else Value(v.text, args[0].tags)
        if name.startswith("zlib.") and any(w in method.lower() for w in ("unzip", "inflate", "gunzip", "brotlidecompress")):
            return self._decoded(decode("zlib" if "rotli" not in method else "?", args[0] if args else UNKNOWN), node)
        if method == "join" and recv.name == "[]" and recv.text is not None:
            s = ((args[0].text if args else ",") or "").join(recv.text.split("\0"))
            self.text(s, node, recv.hidden)
            return Value(s, recv.tags, hidden=recv.hidden)
        if name in ("path.join", "path.resolve"):
            s = "/".join(v.text if v.text is not None else "{}" for v in args)
            self.text(s, node)
            return Value(s, got.tags)
        if method == "reverse" and recv.name == "[]" and recv.text is not None:
            return Value("\0".join(reversed(recv.text.split("\0"))), recv.tags | {DECODED}, "[]", True)
        if method == "split" and recv.text is not None and args and args[0].text is not None and len(recv.text) < 20000:
            items = list(recv.text) if args[0].text == "" else recv.text.split(args[0].text)
            return Value("\0".join(items), recv.tags, "[]", recv.hidden)
        if method == "replace" and recv.text is not None and len(args) == 2 and args[0].text and args[1].text is not None:
            return Value(recv.text.replace(args[0].text, args[1].text, 1), recv.tags, hidden=recv.hidden)
        if method == "concat" and recv.text is not None and recv.name != "[]":
            out = recv
            for v in args:
                out = concat(out, v)
            return out
        if method in ("toString", "trim", "slice", "toLowerCase", "String", "text", "json"):
            if method == "toString" and args and args[0].text == "utf8" or not args:
                return Value(recv.text if recv.name != "[]" else None, got.tags | source, hidden=recv.hidden)
            return Value(tags=got.tags | source)
        if method in ("readFile", "readFileSync", "createReadStream", "open", "openSync") and args:
            return Value(None, got.tags | tables.path_tags(args[0].text or "", got.tags), "file")
        if name == "Date.now" or name == "Date" and not args:
            return Value(tags=frozenset({NOW}))
        if name in ("Date", "Date.UTC", "Date.parse") and args and (args[0].text or "")[:4].isdigit():
            return Value(tags=frozenset({FIXED}))
        if DATE_PART.match(method) and (NOW in recv.tags or "Date" in recv.name):
            return Value(tags=frozenset({DATE}))
        if method in ("serialize", "serializeArray") or method == "val" and not args or name == "FormData":
            return Value(tags=got.tags | {TYPED})
        made = name if name and not name.startswith("?") else ""
        return Value(None, got.tags | source, made)

    def _chars(self, items: list[str], tags: frozenset[str]) -> Value:
        try:
            s = "".join(chr(int(i, 0)) for i in items if i)
        except (ValueError, OverflowError):
            return Value(tags=tags | {MIXED})
        return Value(s or None, tags | {MIXED}, hidden=bool(s))

    def _decoded(self, v: Value, node: Node) -> Value:
        if v.text and len(v.text) > 3:
            self.text(v.text, node, hidden=True)
        return v

    # -- statements --

    def bind(self, target: Node, v: Value, declare: bool) -> None:
        kind = target.type
        if kind in ("identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"):
            name = self.src(target)
            self.put(name, v if v.name or v.text is not None or v.tags else UNKNOWN, declare)
        elif kind in ("object_pattern", "object"):
            for c in target.named_children:
                if c.type in ("shorthand_property_identifier_pattern", "shorthand_property_identifier"):
                    prop = self.src(c)
                    self.put(prop, Value(None, v.tags, f"{v.name}.{prop}" if v.name else ""), declare)
                elif c.type in ("pair_pattern", "pair"):
                    key, val = c.child_by_field_name("key"), c.child_by_field_name("value")
                    if key is not None and val is not None:
                        prop = self.src(key).strip("'\"")
                        self.bind(val, Value(None, v.tags, f"{v.name}.{prop}" if v.name else ""), declare)
                elif c.type == "object_assignment_pattern" and c.named_children:
                    self.bind(c.named_children[0], Value(tags=v.tags), declare)
        elif kind == "array_pattern":
            for c in target.named_children:
                self.bind(c, Value(tags=v.tags), declare)
        elif kind == "assignment_pattern":
            self.bind(target.named_children[0], v, declare)
        elif kind == "rest_pattern" and target.named_children:
            self.bind(target.named_children[0], Value(tags=v.tags), declare)
        elif kind in ("member_expression", "subscript_expression"):
            self.value(target)
            field = target.child_by_field_name("property")
            if field is not None and self.src(field) == "src" and v.tags:  # new Image().src = address + data
                self.out.calls.append(Call("Image.src", [v], {}, target.start_point[0] + 1, self.here))
            obj = target.child_by_field_name("object")
            if obj is not None and obj.type == "identifier" and v.tags:
                old = self.look(self.src(obj))
                self.put(self.src(obj), Value(None, old.tags | v.tags, old.name), False)

    def picks(self, name: str, index: int) -> bool:
        """Does this local function only take single fields from that argument? Then the result does not carry all of it."""
        names, body = self.bodies.get(name, ([], None))
        if body is None or index >= len(names) or not re.fullmatch(r"[\w$]+", names[index]):
            return False
        uses = re.findall(rf"(?<![\w$.]){re.escape(names[index])}(?![\w$])(\s*\??\.\s*[\w$])?", self.src(body))
        return all(uses)

    def function(self, node: Node, param: Value, run: bool, given: list[Value] | None = None, name: str = "") -> Value:
        """Walk a function body. Anonymous functions that run right away belong to the code around them."""
        name_node = node.child_by_field_name("name")
        name = name or (self.src(name_node) if name_node is not None else "")
        if not run:
            self.scope.append(name or f"anonymous:{node.start_byte}")
        layer: dict[str, Value] = {}
        self.vars.append(layer)
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if params is not None:
            items = [params] if params.type == "identifier" else params.named_children
            if name and (body := node.child_by_field_name("body")) is not None:
                self.bodies[name] = ([self.src(p) for p in items], body)
            for i, p in enumerate(items):
                known = self.params.get(name, [])
                self.bind(p, given[i] if given and i < len(given) else Value(tags=param.tags | (known[i] if i < len(known) else frozenset())),
                          True)
        body = node.child_by_field_name("body")
        out = UNKNOWN
        if body is not None:
            if body.type == "statement_block":
                self.walk(body)
            else:
                out = self.value(body)
                if out.tags and name:
                    self.returns[name] = told(name, out.tags)
        self.vars.pop()
        if not run:
            self.scope.pop()
        return out

    def walk(self, node: Node) -> None:
        self.depth += 1
        if self.depth < 220 and self.out.complete:
            for c in node.named_children:
                self.statement(c)
        self.depth -= 1

    def statement(self, node: Node) -> None:
        kind = node.type
        if kind == "comment":
            return
        if kind in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                if d.type != "variable_declarator":
                    continue
                target, init = d.child_by_field_name("name"), d.child_by_field_name("value")
                if target is None:
                    continue
                if init is not None and init.type in FUNCTIONS and target.type == "identifier":
                    self.put(self.src(target), Value(name=self.src(target)), True)
                    self.function(init, UNKNOWN, run=False, name=self.src(target))
                else:
                    self.bind(target, self.value(init), True)
        elif kind == "import_statement":
            source = node.child_by_field_name("source")
            if source is None:
                return
            module = self.src(source).strip("'\"").removeprefix("node:")
            self.out.imports.append((module, node.start_point[0] + 1, self.here))
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for c in clause.named_children:
                    if c.type == "identifier":
                        self.put(self.src(c), Value(name=module), True)
                    elif c.type == "namespace_import" and c.named_children:
                        self.put(self.src(c.named_children[0]), Value(name=module), True)
                    elif c.type == "named_imports":
                        for s in c.named_children:
                            what, alias = s.child_by_field_name("name"), s.child_by_field_name("alias")
                            if what is not None:
                                self.put(self.src(alias or what), Value(name=f"{module}.{self.src(what)}"), True)
        elif kind == "return_statement":
            v = self.value(node.named_children[0]) if node.named_children else UNKNOWN
            if v.tags and self.here:
                self.returns[self.here] = self.returns.get(self.here, frozenset()) | told(self.here, v.tags)
        elif kind == "if_statement" and "require.main" in self.src(node.child_by_field_name("condition") or node)[:200]:
            self.scope.append("__main__")
            self.walk(node)
            self.scope.pop()
        elif kind in FUNCTIONS:
            name = node.child_by_field_name("name")
            if name is not None and kind != "method_definition":
                self.put(self.src(name), Value(name=self.src(name)), True)
            self.function(node, UNKNOWN, run=False)
        elif kind in ("for_in_statement",):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None:
                for part in left.named_children if left.named_child_count else [left]:
                    self.bind(part, Value(tags=self.value(right).tags), True)
            body = node.child_by_field_name("body")
            if body is not None:
                self.statement(body)
        elif kind.endswith("_statement") or kind in ("statement_block", "program", "else_clause", "catch_clause", "finally_clause",
                                                     "switch_body", "switch_case", "switch_default", "class_body",
                                                     "class_declaration", "export_statement"):
            if kind == "class_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    self.out.called.setdefault(self.src(name), set()).add("constructor")
                    self.put(self.src(name), Value(name=self.src(name)), True)
            self.walk(node)
        else:
            self.value(node)


def read(text: str, limit: int = MAX_STEPS) -> Source:
    raw = text.encode("utf-8", "replace")
    if raw.startswith(b"#!"):
        raw = b"//" + raw[2:]
    tree = Parser(LANG).parse(raw)
    reader = Reader()
    reader.limit, done = limit, 0
    try:
        reader.walk(tree.root_node)
        # The second pass knows what each local function returns and receives.
        if (reader.returns or reader.params) and reader.steps < limit // 2:
            done, reader = reader.steps, Reader(reader)
            reader.walk(tree.root_node)
    except RecursionError:
        reader.out.parsed = False
    # Broken or heavily disguised files still give a partial tree. Say so when most of it is an error.
    if tree.root_node.type == "ERROR":
        reader.out.parsed = False
    reader.out.steps = done + reader.steps
    reader.out.complete = reader.out.complete and not reader.deep
    return reader.out
