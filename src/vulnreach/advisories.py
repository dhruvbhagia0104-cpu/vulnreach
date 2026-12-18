"""Vulnerability advisories, enriched with *where* the vulnerable code is.

Public advisory databases (OSV, GitHub) say which package versions are affected,
but for Python they rarely say which functions. Reachability needs that, so each
entry here adds `triggers`: the public API calls that lead into the vulnerable
code, optionally with argument conditions.

The bundled entries are a curated starting set. Always check the linked advisory;
add your own entries in a YAML/JSON file with the same shape (`--advisories`).
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

BUNDLED: list[dict] = [
    {
        "id": "CVE-2020-14343",
        "aliases": ["GHSA-8q59-q68h-6hv4"],
        "package": "PyYAML",
        "imports": ["yaml"],
        "affected": "<5.4",
        "fixed": "5.4",
        "severity": "critical",
        "summary": "Arbitrary code execution when loading untrusted YAML with FullLoader (full_load / load).",
        "triggers": [
            {"symbol": "yaml.full_load"},
            {"symbol": "yaml.full_load_all"},
            {"symbol": "yaml.unsafe_load"},
            {"symbol": "yaml.load", "arg": {"kw": "Loader", "pos": 1,
                                            "safe": ["SafeLoader", "CSafeLoader", "BaseLoader"],
                                            "missing": "vulnerable"}},
            {"symbol": "yaml.load_all", "arg": {"kw": "Loader", "pos": 1,
                                                "safe": ["SafeLoader", "CSafeLoader", "BaseLoader"],
                                                "missing": "vulnerable"}},
        ],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-14343",
    },
    {
        "id": "CVE-2023-50447",
        "aliases": ["GHSA-3f63-hfp8-52jq"],
        "package": "Pillow",
        "imports": ["PIL"],
        "affected": "<10.2.0",
        "fixed": "10.2.0",
        "severity": "high",
        "summary": "Arbitrary code execution via the `environment` argument of PIL.ImageMath.eval.",
        "triggers": [{"symbol": "PIL.ImageMath.eval"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-50447",
    },
    {
        "id": "CVE-2024-22195",
        "aliases": ["GHSA-h5c8-rqwp-cp95"],
        "package": "Jinja2",
        "imports": ["jinja2"],
        "affected": "<3.1.3",
        "fixed": "3.1.3",
        "severity": "medium",
        "summary": "Cross-site scripting: the xmlattr filter accepts keys containing spaces.",
        "triggers": [{"symbol": "jinja2.filters.do_xmlattr"}, {"template_filter": "xmlattr"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-22195",
    },
    {
        "id": "CVE-2023-32681",
        "aliases": ["GHSA-j8r2-6x86-q33q"],
        "package": "requests",
        "imports": ["requests"],
        "affected": ">=2.3.0,<2.31.0",
        "fixed": "2.31.0",
        "severity": "medium",
        "summary": "Proxy-Authorization header leaked to the destination server when following HTTPS redirects.",
        "triggers": [{"symbol": "requests.*"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-32681",
    },
    {
        "id": "CVE-2023-43804",
        "aliases": ["GHSA-v845-jxx5-vc9f"],
        "package": "urllib3",
        "imports": ["urllib3"],
        "affected": "<1.26.17",
        "fixed": "1.26.17",
        "severity": "medium",
        "summary": "Cookie header not stripped on cross-origin redirects.",
        "triggers": [{"symbol": "urllib3.PoolManager.*"}, {"symbol": "urllib3.request"},
                     {"symbol": "urllib3.poolmanager.PoolManager.*"}],
        "via": [{"package": "requests", "symbol": "requests.*"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-43804",
    },
    {
        "id": "CVE-2024-34069",
        "aliases": ["GHSA-2g68-c3qc-8985"],
        "package": "Werkzeug",
        "imports": ["werkzeug"],
        "affected": "<3.0.3",
        "fixed": "3.0.3",
        "severity": "high",
        "summary": "The interactive debugger can be abused for remote code execution.",
        "triggers": [{"symbol": "werkzeug.debug.DebuggedApplication"},
                     {"symbol": "werkzeug.serving.run_simple", "arg": {"kw": "use_debugger", "vulnerable": ["True"]}},
                     {"symbol": "flask.Flask.run", "arg": {"kw": "debug", "vulnerable": ["True"]}},
                     {"symbol": "flask.Flask().run", "arg": {"kw": "debug", "vulnerable": ["True"]}}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-34069",
    },
    {
        "id": "CVE-2022-29217",
        "aliases": ["GHSA-ffqj-6fqr-9h24"],
        "package": "PyJWT",
        "imports": ["jwt"],
        "affected": ">=1.5.0,<2.4.0",
        "fixed": "2.4.0",
        "severity": "high",
        "summary": "Key confusion when decode() is allowed to pick the algorithm from the token.",
        "triggers": [{"symbol": "jwt.decode", "arg": {"kw": "algorithms",
                                                      "vulnerable": ["jwt.algorithms.get_default_algorithms()"]}}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-29217",
    },
    {
        "id": "CVE-2023-48795",
        "aliases": ["GHSA-45x7-px36-x8w8"],
        "package": "paramiko",
        "imports": ["paramiko"],
        "affected": "<3.4.0",
        "fixed": "3.4.0",
        "severity": "medium",
        "summary": "Terrapin attack: SSH prefix truncation weakens channel integrity.",
        "triggers": [{"symbol": "paramiko.SSHClient.*"}, {"symbol": "paramiko.Transport.*"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
    },
    {
        "id": "CVE-2024-6345",
        "aliases": ["GHSA-cx63-2mw6-8hw5"],
        "package": "setuptools",
        "imports": ["setuptools", "pkg_resources"],
        "affected": "<70.0.0",
        "fixed": "70.0.0",
        "severity": "high",
        "summary": "Remote code execution through crafted URLs in package_index download functions.",
        "triggers": [{"symbol": "setuptools.package_index.*"}],
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6345",
    },
]


def norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_advisories(extra: str | None = None) -> list[dict]:
    advs = [dict(a) for a in BUNDLED]
    if extra:
        text = Path(extra).read_text()
        if extra.endswith((".yml", ".yaml")):
            import yaml
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        advs += data if isinstance(data, list) else data.get("advisories", [])
    return advs


def is_affected(adv: dict, version: str) -> bool:
    try:
        return Version(version) in SpecifierSet(adv["affected"])
    except InvalidVersion:
        return True  # can't tell: be conservative


def parse_requirements(text: str) -> dict[str, str]:
    """`name==version` pins (also accepts `pip freeze` output)."""
    pins = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;]+)", line)
        if m:
            pins[norm_pkg(m.group(1))] = m.group(3)
    return pins


def symbol_matches(pattern: str, callee: str) -> bool:
    if pattern.endswith(".*"):
        base = pattern[:-2]
        return callee == base or callee.startswith(base + ".") or callee.startswith(base + "(")
    return fnmatch.fnmatchcase(callee, pattern)
