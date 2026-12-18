import textwrap
from pathlib import Path

from vulnreach.callgraph import build_graph, reachability


def write(tmp: Path, files: dict[str, str]) -> Path:
    for name, body in files.items():
        p = tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body))
    return tmp


def callees(g):
    return {c.callee for c in g.calls}


def test_aliases_and_from_imports(tmp_path):
    root = write(tmp_path, {"m.py": """
        import yaml as y
        from PIL import ImageMath as IM
        from os.path import join
        y.safe_load("a")
        IM.eval("1")
        join("a", "b")
    """})
    assert {"yaml.safe_load", "PIL.ImageMath.eval", "os.path.join"} <= callees(build_graph(root))


def test_local_types_self_attributes_and_methods(tmp_path):
    root = write(tmp_path, {"svc.py": """
        import requests
        class Client:
            def __init__(self):
                self.s = requests.Session()
            def fetch(self):
                return self.s.get("https://x")
        def run():
            c = Client()
            c.fetch()
        if __name__ == "__main__":
            run()
    """})
    g = build_graph(root)
    assert "requests.Session.get" in callees(g)
    r = reachability(g)
    site = next(c for c in g.calls if c.callee == "requests.Session.get")
    chain = [c.callee for c in r.chain_to(site)]
    assert chain == ["svc.run", "svc.Client.fetch", "requests.Session.get"]


def test_routes_are_entry_points_and_dead_code_is_not(tmp_path):
    root = write(tmp_path, {"app.py": """
        from flask import Flask
        import yaml
        app = Flask(__name__)
        @app.route("/x", methods=["POST"])
        def x():
            return helper()
        def helper():
            return yaml.load("a")
        def unused():
            return yaml.load("b")
    """})
    g = build_graph(root)
    r = reachability(g)
    entries = {f.entry for f in g.funcs.values() if f.entry}
    assert "HTTP POST /x" in entries
    assert "app.helper" in r.parent and "app.unused" not in r.parent


def test_kwargs_are_resolved(tmp_path):
    root = write(tmp_path, {"a.py": "import yaml\nyaml.load(d, Loader=yaml.SafeLoader)\n"})
    [site] = [c for c in build_graph(root).calls if c.callee == "yaml.load"]
    assert site.kwargs == {"Loader": "yaml.SafeLoader"}


def test_relative_imports(tmp_path):
    root = write(tmp_path, {"pkg/__init__.py": "", "pkg/util.py": "def f():\n    pass\n",
                            "pkg/main.py": "from .util import f\nf()\n"})
    assert "pkg.util.f" in callees(build_graph(root))


def test_syntax_errors_are_reported_not_fatal(tmp_path):
    root = write(tmp_path, {"bad.py": "def (:\n", "ok.py": "import json\njson.dumps(1)\n"})
    g = build_graph(root)
    assert g.errors and "json.dumps" in callees(g)
