"""Decide, for each known vulnerability in your dependencies, whether your code can reach it."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .advisories import is_affected, load_advisories, norm_pkg, parse_requirements, symbol_matches
from .callgraph import CallSite, Graph, Reach, build_graph, reachability

STATUS_ORDER = ["reachable", "unreachable_call", "safe_usage", "imported_not_called", "not_imported", "unknown"]
STATUS_TEXT = {
    "reachable": "Reachable: your code calls the vulnerable function",
    "unreachable_call": "Called only from code no entry point reaches",
    "safe_usage": "Called, but only in a safe way",
    "imported_not_called": "Package used, vulnerable function never called",
    "not_imported": "Package never imported by your code",
    "unknown": "No function-level data: treat as reachable",
}
VEX = {  # OpenVEX status + justification
    "reachable": ("affected", None),
    "unknown": ("under_investigation", None),
    "unreachable_call": ("not_affected", "vulnerable_code_not_in_execute_path"),
    "safe_usage": ("not_affected", "vulnerable_code_not_in_execute_path"),
    "imported_not_called": ("not_affected", "vulnerable_code_not_in_execute_path"),
    "not_imported": ("not_affected", "vulnerable_code_not_in_execute_path"),
}
TEMPLATE_EXT = (".html", ".htm", ".j2", ".jinja", ".jinja2", ".txt", ".xml")


def _last(s: str) -> str:
    return s.rstrip("()").split(".")[-1]


def _arg_verdict(site: CallSite, cond: dict) -> tuple[bool, str]:
    """(is_vulnerable, explanation) for a call site under an argument condition."""
    value = site.kwargs.get(cond.get("kw", ""))
    if value is None and "pos" in cond and len(site.args) > cond["pos"]:
        value = site.args[cond["pos"]]
    name = cond.get("kw") or f"argument {cond.get('pos')}"
    if value is None:
        if cond.get("missing") == "vulnerable":
            return True, f"`{name}` not given, so the unsafe default is used"
        return False, f"`{name}` not given (safe default)"
    if "safe" in cond:
        if _last(value) in cond["safe"]:
            return False, f"`{name}={value}` is a safe choice"
        return True, f"`{name}={value}` is not one of the safe options ({', '.join(cond['safe'])})"
    if "vulnerable" in cond:
        hit = value in cond["vulnerable"] or _last(value) in [_last(v) for v in cond["vulnerable"]]
        return (True, f"`{name}={value}` triggers the vulnerable behaviour") if hit else \
               (False, f"`{name}={value}` avoids the vulnerable behaviour")
    return True, ""


def _frame(cs: CallSite) -> dict:
    return {"caller": cs.caller, "callee": cs.callee, "file": cs.file, "line": cs.line, "code": cs.code}


def _scan_templates(root: Path) -> dict[str, list[tuple[str, int, str]]]:
    """filter name -> [(template path, line, code)]"""
    found: dict[str, list] = {}
    for p in root.rglob("*"):
        if not p.is_file() or not p.name.endswith(TEMPLATE_EXT) or {"node_modules", ".git", ".venv"} & set(p.parts):
            continue
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            for m in re.finditer(r"\|\s*([A-Za-z_]\w*)", line):
                if "{{" in line or "{%" in line:
                    found.setdefault(m.group(1), []).append((str(p.relative_to(root)), i, line.strip()[:200]))
    return found


def analyze(project: str | Path, requirements: str | Path | None = None, advisories: str | None = None,
            entry_mode: str = "app", name: str | None = None, osv: bool = False) -> dict:
    root = Path(project).resolve()
    req_path = Path(requirements) if requirements else root / "requirements.txt"
    pins = parse_requirements(req_path.read_text()) if req_path.exists() else {}
    advs = load_advisories(advisories)
    if osv:
        from .osv import fetch_osv
        advs = fetch_osv(pins, advs)

    g: Graph = build_graph(root)
    reach: Reach = reachability(g, entry_mode)
    templates = _scan_templates(root)
    reached_calls = [c for c in g.calls if c.caller in reach.parent]

    results = []
    for adv in advs:
        pkg = norm_pkg(adv["package"])
        if pkg not in pins:
            continue
        version = pins[pkg]
        if not is_affected(adv, version):
            continue
        imported_files = sorted({f for imp in adv.get("imports", []) for f in g.imports.get(imp, set())})
        evidence: list[dict] = []
        safe_sites: list[dict] = []
        dead_sites: list[dict] = []

        for trig in adv.get("triggers", []):
            if "template_filter" in trig:
                for tpl, line, code in templates.get(trig["template_filter"], []):
                    renders = [c for c in reached_calls if c.args and tpl.endswith(c.args[0].strip("'\""))]
                    if renders:
                        r = renders[0]
                        chain = [_frame(c) for c in reach.chain_to(r)]
                        chain.append({"caller": f"template {tpl}", "callee": f"|{trig['template_filter']} filter",
                                      "file": tpl, "line": line, "code": code})
                        evidence.append({"entry": reach.entry_of.get(chain[0]["caller"], ""), "chain": chain,
                                         "why": f"template uses the `{trig['template_filter']}` filter"})
                continue
            for site in g.calls:
                if not symbol_matches(trig["symbol"], site.callee):
                    continue
                vulnerable, why = (True, "")
                if "arg" in trig:
                    vulnerable, why = _arg_verdict(site, trig["arg"])
                if not vulnerable:
                    safe_sites.append({**_frame(site), "why": why})
                elif site.caller in reach.parent:
                    chain = [_frame(c) for c in reach.chain_to(site)]
                    evidence.append({"entry": reach.entry_of.get(site.caller, site.caller), "chain": chain,
                                     "why": why or f"calls `{site.callee}`"})
                else:
                    dead_sites.append({**_frame(site), "why": why or "no entry point reaches this function"})

        for via in adv.get("via", []):
            for site in reached_calls:
                if symbol_matches(via["symbol"], site.callee):
                    chain = [_frame(c) for c in reach.chain_to(site)]
                    evidence.append({"entry": reach.entry_of.get(site.caller, site.caller), "chain": chain,
                                     "why": f"reached through `{via['package']}`, which uses {adv['package']} internally"})

        # one chain per entry point is plenty
        uniq, seen = [], set()
        # Prefer chains that start at a real entry point (route, CLI) over import-time code.
        for ev in sorted(evidence, key=lambda e: (e["entry"].startswith("import of"), len(e["chain"]))):
            k = (ev["entry"], ev["chain"][-1]["file"], ev["chain"][-1]["line"])
            if k not in seen:
                seen.add(k)
                uniq.append(ev)

        if not adv.get("triggers") and not adv.get("via"):
            status = "unknown" if imported_files else "not_imported"
        elif uniq:
            status = "reachable"
        elif dead_sites:
            status = "unreachable_call"
        elif safe_sites:
            status = "safe_usage"
        elif imported_files:
            status = "imported_not_called"
        else:
            status = "not_imported"

        results.append({
            "id": adv["id"], "aliases": adv.get("aliases", []), "package": adv["package"],
            "installed": version, "fixed": adv.get("fixed"), "severity": adv.get("severity", "medium"),
            "summary": adv.get("summary", ""), "url": adv.get("url"),
            "status": status, "status_text": STATUS_TEXT[status],
            "vex": {"status": VEX[status][0], "justification": VEX[status][1]},
            "evidence": uniq[:10], "safe_sites": safe_sites[:10], "dead_sites": dead_sites[:10],
            "imported_in": imported_files[:20],
            "triggers": [t.get("symbol") or f"|{t.get('template_filter')} (template)" for t in adv.get("triggers", [])],
        })

    results.sort(key=lambda r: (STATUS_ORDER.index(r["status"]),
                                ["critical", "high", "medium", "low"].index(r["severity"])))
    counts = {s: sum(1 for r in results if r["status"] == s) for s in STATUS_ORDER}
    entries = [{"name": f.entry, "function": f.qname, "file": f.file, "line": f.line}
               for f in g.funcs.values() if f.entry and f.kind != "module"]
    return {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": name or root.name,
        "summary": {
            "dependencies": len(pins),
            "vulnerabilities": len(results),
            "must_fix": counts["reachable"] + counts["unknown"],
            "noise": len(results) - counts["reachable"] - counts["unknown"],
            "by_status": counts,
            "files": len({f.file for f in g.funcs.values()}),
            "functions": sum(1 for f in g.funcs.values() if f.kind in ("function", "method")),
            "call_sites": len(g.calls),
            "entry_points": len(entries),
        },
        "entry_points": entries,
        "results": results,
        "dependencies": pins,
        "parse_errors": g.errors,
    }
