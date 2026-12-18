"""vulnreach command line.

    vulnreach demo                               # scan the bundled demo app
    vulnreach scan PATH [--osv] [--vex out.json] # scan your project
    vulnreach serve                              # dashboard
    vulnreach export-site _site                  # static dashboard (GitHub Pages)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .analyze import analyze
from .report import render_markdown, render_terminal
from .vex import to_openvex

REPORTS_DIR = Path(os.environ.get("VULNREACH_REPORTS", Path.home() / ".local" / "share" / "vulnreach" / "reports"))
DEMO_APP = Path(__file__).parent / "demo_app"


def save(report: dict, reports: Path) -> Path:
    report["id"] = hashlib.sha1(f"{report['project']}|{report['generated_at']}".encode()).hexdigest()[:12]
    reports.mkdir(parents=True, exist_ok=True)
    out = reports / f"{report['id']}.json"
    out.write_text(json.dumps(report, indent=1))
    return out


def _outputs(r: dict, a) -> None:
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1))
    if a.markdown:
        Path(a.markdown).write_text(render_markdown(r))
    if a.vex:
        Path(a.vex).write_text(json.dumps(to_openvex(r), indent=1))


def cmd_scan(a) -> int:
    r = analyze(a.path, a.requirements, a.advisories, a.entry, a.name, osv=a.osv)
    save(r, Path(a.reports))
    _outputs(r, a)
    print(render_terminal(r))
    if r["parse_errors"]:
        print(f"\n{len(r['parse_errors'])} file(s) could not be parsed", file=sys.stderr)
    return 1 if a.fail_on == "reachable" and r["summary"]["must_fix"] else 0


def cmd_demo(a) -> int:
    r = analyze(DEMO_APP, name="acme-orders (demo)")
    path = save(r, Path(a.reports))
    _outputs(r, a)
    print(render_terminal(r))
    print(f"\nsaved {path}. Run `vulnreach serve` to explore it.", file=sys.stderr)
    return 0


def cmd_serve(a) -> int:
    import uvicorn
    from .server import create_app
    print(f"vulnreach dashboard → http://{a.host}:{a.port}", file=sys.stderr)
    uvicorn.run(create_app(Path(a.reports)), host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_export(a) -> int:
    import shutil
    from .server import WEB_DIST, list_reports
    if not WEB_DIST.exists():
        print("dashboard not built: cd web && npm ci && npm run build", file=sys.stderr)
        return 2
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(WEB_DIST, out)
    (out / "api" / "reports").mkdir(parents=True)
    items = list_reports(Path(a.reports))
    (out / "api" / "reports.json").write_text(json.dumps({"reports": items}))
    for it in items:
        shutil.copy(Path(a.reports) / f"{it['id']}.json", out / "api" / "reports" / f"{it['id']}.json")
    (out / ".nojekyll").write_text("")
    print(f"exported {len(items)} report(s) to {out}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vulnreach", description="Which known vulnerabilities can your code actually reach?")
    p.add_argument("--reports", default=str(REPORTS_DIR))
    sub = p.add_subparsers(dest="cmd", required=True)

    def outputs(sp):
        sp.add_argument("--json")
        sp.add_argument("--markdown")
        sp.add_argument("--vex", help="write an OpenVEX document here")

    s = sub.add_parser("scan", help="scan a Python project")
    s.add_argument("path")
    s.add_argument("-r", "--requirements", help="pinned requirements (default: PATH/requirements.txt)")
    s.add_argument("--advisories", help="extra advisories (JSON/YAML) with triggers")
    s.add_argument("--osv", action="store_true", help="also pull advisories from osv.dev")
    s.add_argument("--entry", choices=["app", "all"], default="app",
                   help="app: routes/CLIs/import-time code are entry points; all: every function (libraries)")
    s.add_argument("--name")
    s.add_argument("--fail-on", choices=["reachable", "never"], default="never")
    outputs(s)
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("demo", help="scan the bundled demo app")
    outputs(d)
    d.set_defaults(func=cmd_demo)

    sv = sub.add_parser("serve", help="dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8767)
    sv.set_defaults(func=cmd_serve)

    ex = sub.add_parser("export-site", help="static dashboard")
    ex.add_argument("out")
    ex.set_defaults(func=cmd_export)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
