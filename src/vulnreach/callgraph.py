"""Static call graph for a Python project.

We resolve, for every call site in the project:
  * imports and aliases   (`import yaml as y`, `from PIL import ImageMath`)
  * project functions      (module functions, class methods, `self.method()`)
  * simple local types     (`s = requests.Session(); s.get(...)` -> requests.Session.get)
  * keyword/positional argument values, so rules can tell `Loader=SafeLoader` from `Loader=FullLoader`

Then we find entry points (web routes, CLI mains, import-time code) and walk the
graph to see which external functions are actually reachable, and through what chain.
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route"}
CLI_DECORATORS = {"command", "task", "group", "callback"}
SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", "site-packages", "build", "dist", ".tox"}


@dataclass
class CallSite:
    caller: str            # qualified name of the calling function
    callee: str            # resolved qualified name (may be external, e.g. yaml.load)
    file: str
    line: int
    code: str
    kwargs: dict[str, str] = field(default_factory=dict)   # kw name -> resolved value text
    args: list[str] = field(default_factory=list)          # positional args resolved text


@dataclass
class FuncInfo:
    qname: str
    file: str
    line: int
    kind: str = "function"    # function | method | module | main
    entry: str | None = None  # human description if this is an entry point


@dataclass
class Graph:
    root: str
    funcs: dict[str, FuncInfo] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    imports: dict[str, set[str]] = field(default_factory=dict)  # top-level package -> files importing it
    templates_rendered: list[CallSite] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def out_edges(self) -> dict[str, list[CallSite]]:
        out: dict[str, list[CallSite]] = {}
        for c in self.calls:
            out.setdefault(c.caller, []).append(c)
        return out


def _module_name(root: Path, path: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) or root.name


def _dotted(node: ast.AST) -> list[str] | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return parts[::-1]
    return None


class _ModuleVisitor(ast.NodeVisitor):
    def __init__(self, g: Graph, module: str, file: str, lines: list[str], local_modules: set[str]):
        self.g, self.module, self.file, self.lines = g, module, file, lines
        self.local_modules = local_modules
        self.imports: dict[str, str] = {}      # alias -> qualified
        self.defs: dict[str, str] = {}         # module-level names -> qualified (functions/classes)
        self.scope: list[str] = []             # stack of qualified function names
        self.class_stack: list[str] = []
        self.var_types: list[dict[str, str]] = [{}]

    # ---------- helpers ----------
    @property
    def current(self) -> str:
        return self.scope[-1] if self.scope else f"{self.module}.<module>"

    def _note_import(self, qualified: str) -> None:
        top = qualified.split(".")[0]
        if top not in self.local_modules:
            self.g.imports.setdefault(top, set()).add(self.file)

    def resolve(self, node: ast.AST) -> str | None:
        parts = _dotted(node)
        if not parts:
            if isinstance(node, ast.Call):
                inner = self.resolve(node.func)
                return f"{inner}()" if inner else None
            return None
        head, rest = parts[0], parts[1:]
        if head == "self" and self.class_stack and rest:
            # self.client.get() where self.client = requests.Session() earlier in the class
            if len(rest) >= 2 and f"self.{rest[0]}" in self.var_types[0]:
                return ".".join([self.var_types[0][f"self.{rest[0]}"], *rest[1:]])
            return ".".join([self.class_stack[-1], *rest])
        for types in reversed(self.var_types):
            if head in types:
                return ".".join([types[head], *rest])
        if head in self.imports:
            return ".".join([self.imports[head], *rest])
        if head in self.defs:
            return ".".join([self.defs[head], *rest])
        return None  # builtins / unknown locals

    def value_text(self, node: ast.AST) -> str:
        if isinstance(node, ast.Constant):
            return repr(node.value)
        r = self.resolve(node)
        if r:
            return r
        try:
            return ast.unparse(node)[:80]
        except Exception:
            return "?"

    # ---------- imports ----------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.imports[a.asname] = a.name
            else:
                self.imports[a.name.split(".")[0]] = a.name.split(".")[0]
            self._note_import(a.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        if node.level:
            pkg = self.module.split(".")
            # for a plain module, level 1 means "same package"
            pkg = pkg[: max(0, len(pkg) - node.level)]
            base = ".".join([*pkg, base] if base else pkg)
        for a in node.names:
            if a.name == "*":
                continue
            q = f"{base}.{a.name}" if base else a.name
            self.imports[a.asname or a.name] = q
            self._note_import(q)

    # ---------- definitions ----------
    def _entry_for(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
        for d in node.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            parts = _dotted(target)
            if not parts:
                continue
            last = parts[-1]
            if last in ROUTE_DECORATORS:
                path = ""
                if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant):
                    path = str(d.args[0].value)
                methods = ""
                if isinstance(d, ast.Call):
                    for kw in d.keywords:
                        if kw.arg == "methods":
                            try:
                                methods = " ".join(ast.literal_eval(kw.value)) + " "
                            except Exception:
                                pass
                verb = last.upper() + " " if last not in ("route", "api_route", "websocket") else methods
                return f"HTTP {verb}{path}".strip()
            if last in CLI_DECORATORS:
                return f"CLI command {node.name}"
        return None

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        parent = self.class_stack[-1] if self.class_stack else (self.scope[-1] if self.scope else self.module)
        qname = f"{parent}.{node.name}"
        if not self.scope and not self.class_stack:
            self.defs[node.name] = qname
        kind = "method" if self.class_stack and (not self.scope or self.scope[-1].startswith(self.class_stack[-1])) else "function"
        self.g.funcs[qname] = FuncInfo(qname, self.file, node.lineno, kind, self._entry_for(node))
        # decorators are evaluated at definition time, in the enclosing scope
        for d in node.decorator_list:
            self.visit(d)
        self.scope.append(qname)
        self.var_types.append({})
        for stmt in node.body:
            self.visit(stmt)
        self.var_types.pop()
        self.scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qname = f"{self.module}.{node.name}" if not self.class_stack else f"{self.class_stack[-1]}.{node.name}"
        if not self.scope and not self.class_stack:
            self.defs[node.name] = qname
        self.g.funcs.setdefault(qname, FuncInfo(qname, self.file, node.lineno, "class"))
        self.class_stack.append(qname)
        for stmt in node.body:
            self.visit(stmt)
        self.class_stack.pop()

    # ---------- __main__ blocks ----------
    def visit_If(self, node: ast.If) -> None:
        t = node.test
        is_main = (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
                   and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in t.comparators))
        if is_main and not self.scope:
            qname = f"{self.module}.<main>"
            self.g.funcs[qname] = FuncInfo(qname, self.file, node.lineno, "main", f"script {self.file}")
            self.scope.append(qname)
            for stmt in node.body:
                self.visit(stmt)
            self.scope.pop()
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.generic_visit(node)

    # ---------- assignments give us simple local types ----------
    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        if isinstance(node.value, ast.Call):
            callee = self.resolve(node.value.func)
            if callee:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.var_types[-1][t.id] = callee
                    elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" \
                            and self.class_stack:
                        # self.client = requests.Session() -> remember for this class
                        self.var_types[0][f"self.{t.attr}"] = callee
        for t in node.targets:
            if not isinstance(t, ast.Name):
                self.visit(t)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if isinstance(item.context_expr, ast.Call) and isinstance(item.optional_vars, ast.Name):
                callee = self.resolve(item.context_expr.func)
                if callee:
                    self.var_types[-1][item.optional_vars.id] = callee
        for stmt in node.body:
            self.visit(stmt)

    # ---------- calls ----------
    def visit_Call(self, node: ast.Call) -> None:
        callee = self.resolve(node.func)
        # self.client.get(...) where self.client was assigned a known type
        if callee is None:
            parts = _dotted(node.func)
            if parts and parts[0] == "self" and len(parts) >= 3:
                key = f"self.{parts[1]}"
                if key in self.var_types[0]:
                    callee = ".".join([self.var_types[0][key], *parts[2:]])
        if callee:
            # constructor call: SomeClass(...) -> SomeClass.__init__
            if callee in self.g.funcs and self.g.funcs[callee].kind == "class":
                callee = f"{callee}.__init__"
            line = self.lines[node.lineno - 1].strip() if 0 < node.lineno <= len(self.lines) else ""
            cs = CallSite(
                caller=self.current, callee=callee, file=self.file, line=node.lineno, code=line[:200],
                kwargs={kw.arg: self.value_text(kw.value) for kw in node.keywords if kw.arg},
                args=[self.value_text(a) for a in node.args],
            )
            self.g.calls.append(cs)
            if callee.endswith(("render_template", "get_template", "TemplateResponse")):
                self.g.templates_rendered.append(cs)
        self.generic_visit(node)


def build_graph(root: str | Path) -> Graph:
    root = Path(root).resolve()
    g = Graph(root=str(root))
    files = [p for p in root.rglob("*.py") if not (SKIP_DIRS & set(p.relative_to(root).parts))]
    local_modules = {_module_name(root, p).split(".")[0] for p in files}
    for path in sorted(files):
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(errors="replace")
            tree = ast.parse(text, filename=rel)
        except (SyntaxError, ValueError) as e:
            g.errors.append(f"{rel}: {e}")
            continue
        module = _module_name(root, path)
        g.funcs[f"{module}.<module>"] = FuncInfo(f"{module}.<module>", rel, 1, "module", f"import of {rel}")
        v = _ModuleVisitor(g, module, rel, text.splitlines(), local_modules)
        # Python resolves names at call time, so functions defined later in the file are callable.
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                v.defs[node.name] = f"{module}.{node.name}"
        v.visit(tree)
    return g


@dataclass
class Reach:
    """Shortest call chain from an entry point to every reachable function."""
    parent: dict[str, CallSite | None]
    entry_of: dict[str, str]

    def chain_to(self, site: CallSite) -> list[CallSite]:
        chain = [site]
        cur = site.caller
        seen = set()
        while self.parent.get(cur) is not None and cur not in seen:
            seen.add(cur)
            cs = self.parent[cur]
            chain.append(cs)
            cur = cs.caller
        return chain[::-1]


def reachability(g: Graph, entry_mode: str = "app") -> Reach:
    """entry_mode: 'app' = routes, CLI mains and import-time code; 'all' = every function (library)."""
    out = g.out_edges()
    entries = [f for f in g.funcs.values() if f.entry or entry_mode == "all"]
    # Prefer real entry points over import-time code when picking the shortest chain.
    entries.sort(key=lambda f: (f.kind == "module", f.qname))
    parent: dict[str, CallSite | None] = {}
    entry_of: dict[str, str] = {}
    q: deque[str] = deque()
    for e in entries:
        if e.qname not in parent:
            parent[e.qname] = None
            entry_of[e.qname] = e.entry or e.qname
            q.append(e.qname)
    while q:
        cur = q.popleft()
        for cs in out.get(cur, []):
            for target in (cs.callee, f"{cs.callee}.__init__"):
                if target in g.funcs and target not in parent:
                    parent[target] = cs
                    entry_of[target] = entry_of[cur]
                    q.append(target)
    return Reach(parent, entry_of)
