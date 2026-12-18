# vulnreach

**Your scanner found 47 CVEs. Which ones can your code actually reach?**

Dependency scanners (Dependabot, pip-audit, Trivy, Snyk) report every vulnerability in every package you install. Most of those can't hurt you: your code never calls the vulnerable function, or calls it safely, or never imports the package at all. Teams drown in the noise and the few real problems wait in the same queue.

vulnreach builds a **call graph** of your Python application, starts from the places where execution actually begins (web routes, CLI mains, import-time code) and follows every call. For each known vulnerability in your pinned dependencies it answers with evidence:

| Verdict | Meaning | VEX status |
|---|---|---|
| 🟥 **Reachable** | A real call path from an entry point to the vulnerable code, shown line by line | `affected` |
| 🟧 **Unknown** | Package used, but no function-level data for this advisory: treat as reachable | `under_investigation` |
| ⬜ **Only in dead code** | Called, but no entry point reaches that function | `not_affected` |
| ✅ **Called safely** | Called with safe arguments, e.g. `yaml.load(…, Loader=SafeLoader)` | `not_affected` |
| ✅ **Never called / never imported** | The vulnerable function, or the whole package, is unused | `not_affected` |

…and writes an **OpenVEX** document, the standard way to tell scanners "not affected, and here's why", so the noise disappears from Trivy, Grype or Dependency-Track with an audit trail.

![Dashboard](docs/overview.png)

```
$ vulnreach demo
acme-orders (demo): 6 of 9 vulnerabilities reachable (8 files, 34 call sites, 6 entry points)
  🟥 CVE-2020-14343   PyYAML      critical Reachable: your code calls the vulnerable function
       ↳ HTTP POST /orders/import → yaml.load (acme_orders/app.py:20)
  🟥 CVE-2023-32681   requests    medium   Reachable: your code calls the vulnerable function
       ↳ HTTP POST /orders/import → WebhookNotifier.order_created → WebhookNotifier._post → requests.Session.post
  🟥 CVE-2024-22195   Jinja2      medium   Reachable: your code calls the vulnerable function
       ↳ HTTP /customers/<cid> → flask.render_template → |xmlattr filter (templates/profile.html:3)
  ⬜ CVE-2023-50447   Pillow      high     Called only from code no entry point reaches
  ✅ CVE-2022-29217   PyJWT       high     Called, but only in a safe way
       ↳ acme_orders/auth.py:8 algorithms=['HS256'] avoids the vulnerable behaviour
  ✅ CVE-2024-6345    setuptools  high     Package never imported by your code
```

## What the analysis understands

- **Imports and aliases:** `import yaml as y`, `from PIL import ImageMath as IM`, relative imports.
- **Project functions and methods:** including `self.method()`, and functions defined later in the file.
- **Simple types:** `s = requests.Session(); s.get()`, and `self.client = …` reused in other methods.
- **Argument-aware triggers:** `Loader=SafeLoader` is safe, `Loader=FullLoader` or no Loader is not; `jwt.decode(algorithms=["HS256"])` is safe.
- **Entry points:** Flask/FastAPI-style route decorators (with methods and paths), Click/Typer-style commands, `if __name__ == "__main__"` blocks, and import-time code. Use `--entry all` for libraries.
- **Templates:** Jinja filters used in `.html` / `.j2` files that a reachable `render_template()` renders.
- **Transitive use:** urllib3 is reachable when requests is (advisories can declare `via`).

## Use it

```bash
pip install -e .
vulnreach demo && vulnreach serve            # dashboard at http://127.0.0.1:8767

vulnreach scan path/to/project               # uses path/to/project/requirements.txt
vulnreach scan . -r requirements.lock --osv  # + every advisory from osv.dev for your pins
vulnreach scan . --vex vex.openvex.json      # OpenVEX for your scanners
trivy fs --vex vex.openvex.json .            # Trivy now hides the not_affected findings
```

### In CI

```yaml
- uses: actions/checkout@v4
- uses: dhruvbhagia0104-cpu/vulnreach@main
  with:
    path: .
    osv: "true"
    fail-on: reachable   # block the PR only for vulnerabilities your code can reach
```

It comments on the PR, writes the job summary, and uploads the JSON report and OpenVEX file as an artifact.

## Advisory data

OSV (`--osv`) tells vulnreach **which** advisories apply to your versions. Function-level **triggers** (which API calls lead into the vulnerable code) come from a curated set in `advisories.py`. Advisories without triggers still get "never imported" (safe) or "unknown" (treat as reachable). Add your own triggers:

```yaml
# my-advisories.yml
- id: CVE-2099-0001
  package: somepkg
  imports: [somepkg]
  affected: "<2.0"
  fixed: "2.0"
  severity: high
  summary: Parser executes code from crafted input
  triggers:
    - symbol: somepkg.parse
      arg: {kw: safe_mode, vulnerable: ["False"]}
```

`vulnreach scan . --advisories my-advisories.yml`

## Limitations (read these)

- Static analysis can't see dynamic imports (`importlib.import_module(name)`), `getattr` tricks, monkey-patching or calls built at runtime. A **reachable** finding is backed by a real call path. **Not reachable** is strong evidence, not proof.
- Type tracking is intentionally simple (assignments from constructors). Calls on objects returned by other functions may be missed. Wildcard triggers like `requests.*` compensate for common libraries.
- Python only. The curated trigger set is small; each entry links to its advisory, so check it before relying on it.

## Project layout

```
callgraph.py   AST → imports, definitions, call sites (with args), entry points; BFS reachability with chains
advisories.py  curated advisories with trigger symbols; version ranges; requirements parsing
analyze.py     per-advisory verdicts and evidence (incl. templates and transitive `via`)
osv.py         osv.dev batch lookup for your pins
vex.py         OpenVEX document
web/           React dashboard: verdict sieve, stack-trace view per reachable CVE, VEX download
demo_app/      acme-orders, a small Flask service with realistic old pins
```

## License

MIT
