"""Pull every known advisory for your pinned versions from OSV (https://osv.dev).

OSV tells us *which* advisories apply. Function-level triggers come from the
curated set; advisories without them still get a useful answer: "package never
imported" (not affected) or "imported, no function data" (treat as reachable).
"""

from __future__ import annotations

import json
import urllib.request

from .advisories import norm_pkg

API = "https://api.osv.dev/v1/querybatch"
VULN = "https://api.osv.dev/v1/vulns/{id}"

# PyPI distribution -> import names, for packages whose names differ.
IMPORT_NAMES = {
    "pyyaml": ["yaml"], "pillow": ["PIL"], "pyjwt": ["jwt"], "beautifulsoup4": ["bs4"],
    "scikit-learn": ["sklearn"], "python-dateutil": ["dateutil"], "pycryptodome": ["Crypto"],
    "opencv-python": ["cv2"], "python-multipart": ["multipart"], "protobuf": ["google.protobuf"],
    "setuptools": ["setuptools", "pkg_resources"], "msgpack-python": ["msgpack"],
}


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def _severity(v: dict) -> str:
    sev = ((v.get("database_specific") or {}).get("severity") or "").lower()
    return {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}.get(sev, "medium")


def fetch_osv(pins: dict[str, str], curated: list[dict], post=_post, get=_get) -> list[dict]:
    names = list(pins)
    queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": pins[n]} for n in names]
    batch = post(API, {"queries": queries})
    known = {a["id"] for a in curated} | {al for a in curated for al in a.get("aliases", [])}
    extra = []
    for name, res in zip(names, batch.get("results", [])):
        for v in res.get("vulns") or []:
            full = get(VULN.format(id=v["id"]))
            ids = {full["id"], *full.get("aliases", [])}
            if ids & known:
                continue  # curated entry (with triggers) already covers it
            fixed = None
            for aff in full.get("affected", []):
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        fixed = ev.get("fixed", fixed)
            cve = next((i for i in sorted(ids) if i.startswith("CVE-")), full["id"])
            extra.append({
                "id": cve, "aliases": sorted(ids - {cve}), "package": name,
                "imports": IMPORT_NAMES.get(norm_pkg(name), [name.replace("-", "_")]),
                "affected": f"<{fixed}" if fixed else ">=0", "fixed": fixed,
                "severity": _severity(full), "summary": full.get("summary") or full.get("details", "")[:160],
                "triggers": [], "url": f"https://osv.dev/vulnerability/{full['id']}",
            })
            known |= ids
    return curated + extra
