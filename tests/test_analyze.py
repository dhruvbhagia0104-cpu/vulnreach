import json
from pathlib import Path

from fastapi.testclient import TestClient

from vulnreach.analyze import analyze
from vulnreach.cli import DEMO_APP, main, save
from vulnreach.osv import fetch_osv
from vulnreach.server import create_app
from vulnreach.vex import to_openvex


def by_pkg(r):
    return {x["package"]: x for x in r["results"]}


def test_demo_verdicts():
    r = by_pkg(analyze(DEMO_APP))
    assert r["PyYAML"]["status"] == "reachable"
    assert r["PyYAML"]["evidence"][0]["entry"] == "HTTP POST /orders/import"
    assert r["Jinja2"]["status"] == "reachable"                 # via template filter
    assert r["urllib3"]["status"] == "reachable"                # transitively via requests
    assert r["requests"]["evidence"][0]["chain"][-1]["callee"] == "requests.Session.post"
    assert r["Werkzeug"]["status"] == "reachable"               # app.run(debug=True)
    assert r["Pillow"]["status"] == "unreachable_call"          # dead code only
    assert r["PyJWT"]["status"] == "safe_usage"                 # explicit algorithms list
    assert r["setuptools"]["status"] == "not_imported"


def test_safe_loader_is_not_flagged(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\n")
    (tmp_path / "app.py").write_text("import yaml\nif __name__ == '__main__':\n    yaml.load(open('a'), Loader=yaml.SafeLoader)\n")
    [x] = analyze(tmp_path)["results"]
    assert x["status"] == "safe_usage"
    (tmp_path / "app.py").write_text("import yaml\nif __name__ == '__main__':\n    yaml.load(open('a'))\n")
    [x] = analyze(tmp_path)["results"]
    assert x["status"] == "reachable"  # missing Loader -> unsafe default on 5.x


def test_fixed_versions_are_ignored(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==6.0.1\nrequests==2.32.3\n")
    (tmp_path / "app.py").write_text("import yaml\n")
    assert analyze(tmp_path)["results"] == []


def test_openvex_document():
    r = analyze(DEMO_APP, name="demo")
    doc = to_openvex(r)
    st = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert st["CVE-2020-14343"]["status"] == "affected"
    assert st["CVE-2024-6345"]["status"] == "not_affected"
    assert st["CVE-2024-6345"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert doc["@context"].startswith("https://openvex.dev/ns/")


def test_osv_merge_with_fake_api():
    def post(url, body):
        return {"results": [{"vulns": [{"id": "GHSA-aaaa"}]} if q["package"]["name"] == "flask" else {}
                            for q in body["queries"]]}

    def get(url):
        return {"id": "GHSA-aaaa", "aliases": ["CVE-2099-0001"], "summary": "test",
                "database_specific": {"severity": "HIGH"},
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "9.9"}]}]}]}

    advs = fetch_osv({"flask": "2.0.0", "pyyaml": "5.3.1"}, [], post=post, get=get)
    assert advs[0]["id"] == "CVE-2099-0001" and advs[0]["affected"] == "<9.9" and advs[0]["severity"] == "high"


def test_api_cli_and_export(tmp_path):
    reports = tmp_path / "r"
    assert main(["--reports", str(reports), "demo", "--vex", str(tmp_path / "v.json")]) == 0
    assert json.loads((tmp_path / "v.json").read_text())["statements"]
    c = TestClient(create_app(reports))
    [item] = c.get("/api/reports.json").json()["reports"]
    assert item["must_fix"] == 6
    assert c.get(f"/api/reports/{item['id']}.json").json()["project"] == "acme-orders (demo)"
    assert c.get("/api/reports/..%2Fx.json").status_code in (400, 404)
    assert main(["--reports", str(reports), "export-site", str(tmp_path / "site")]) == 0
    assert (tmp_path / "site" / "api" / "reports.json").exists()
    assert main(["--reports", str(reports), "scan", str(DEMO_APP), "--fail-on", "reachable"]) == 1
