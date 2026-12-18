"""OpenVEX output (https://github.com/openvex/spec).

A VEX document tells scanners (Trivy, Grype, Dependency-Track…) which CVEs do not
affect this product, and why, so those alerts can be suppressed with evidence.
"""

from __future__ import annotations

import hashlib


def to_openvex(report: dict, author: str = "vulnreach", product: str | None = None) -> dict:
    product = product or f"pkg:generic/{report['project']}"
    statements = []
    for r in report["results"]:
        st = {
            "vulnerability": {"name": r["id"], "aliases": r.get("aliases", [])},
            "products": [{"@id": product, "subcomponents": [
                {"@id": f"pkg:pypi/{r['package'].lower()}@{r['installed']}"}]}],
            "status": r["vex"]["status"],
        }
        if r["vex"]["justification"]:
            st["justification"] = r["vex"]["justification"]
            detail = r["status_text"]
            if r["safe_sites"]:
                detail += ": " + "; ".join(f"{s['file']}:{s['line']} {s['why']}" for s in r["safe_sites"][:3])
            elif r["dead_sites"]:
                detail += ": " + "; ".join(f"{s['file']}:{s['line']}" for s in r["dead_sites"][:3])
            st["impact_statement"] = detail
        elif r["vex"]["status"] == "affected":
            ev = r["evidence"][0] if r["evidence"] else None
            st["action_statement"] = (f"Upgrade {r['package']} to {r['fixed']} or later."
                                      + (f" Reachable from {ev['entry']}." if ev else ""))
        statements.append(st)
    doc_id = hashlib.sha256(f"{report['project']}|{report['generated_at']}".encode()).hexdigest()[:16]
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://openvex.dev/docs/vulnreach/{doc_id}",
        "author": author,
        "timestamp": report["generated_at"],
        "version": 1,
        "tooling": f"vulnreach {report['tool_version']}",
        "statements": statements,
    }
