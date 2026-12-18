"""Terminal and markdown (PR comment) output."""

from __future__ import annotations

MARKER = "<!-- vulnreach-report -->"
ICON = {"reachable": "🟥", "unknown": "🟧", "unreachable_call": "⬜", "safe_usage": "✅",
        "imported_not_called": "✅", "not_imported": "✅"}


def chain_text(ev: dict) -> str:
    hops = [f"`{f['callee']}` ({f['file']}:{f['line']})" for f in ev["chain"]]
    return f"{ev['entry']} → " + " → ".join(hops)


def render_markdown(r: dict) -> str:
    s = r["summary"]
    lines = [MARKER, f"## 🎯 vulnreach: which vulnerabilities can `{r['project']}` actually reach?", ""]
    if not s["vulnerabilities"]:
        lines.append("✅ No known vulnerabilities in the pinned dependencies.")
        return "\n".join(lines)
    lines.append(f"**{s['must_fix']} of {s['vulnerabilities']}** known vulnerabilities are reachable from your code. "
                 f"The other {s['noise']} can't be triggered by it (exported as VEX).")
    lines += ["", "| | Vulnerability | Package | Severity | Verdict |", "|---|---|---|---|---|"]
    for x in r["results"]:
        lines.append(f"| {ICON[x['status']]} | [{x['id']}]({x['url']}) | {x['package']} {x['installed']} → {x['fixed']} | "
                     f"{x['severity']} | {x['status_text']} |")
    reach = [x for x in r["results"] if x["status"] == "reachable"]
    if reach:
        lines += ["", "### How your code reaches them", ""]
        for x in reach:
            lines.append(f"- **{x['id']}** ({x['package']}): {chain_text(x['evidence'][0])}")
    return "\n".join(lines)


def render_terminal(r: dict) -> str:
    s = r["summary"]
    out = [f"{r['project']}: {s['must_fix']} of {s['vulnerabilities']} vulnerabilities reachable "
           f"({s['files']} files, {s['call_sites']} call sites, {s['entry_points']} entry points)"]
    for x in r["results"]:
        out.append(f"  {ICON[x['status']]} {x['id']:<16} {x['package']:<11} {x['severity']:<8} {x['status_text']}")
        if x["evidence"]:
            out.append(f"       ↳ {chain_text(x['evidence'][0]).replace('`', '')}")
        elif x["safe_sites"]:
            out.append(f"       ↳ {x['safe_sites'][0]['file']}:{x['safe_sites'][0]['line']} {x['safe_sites'][0]['why'].replace('`', '')}")
    return "\n".join(out)
