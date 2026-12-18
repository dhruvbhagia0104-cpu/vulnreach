import { useEffect, useState } from "react";

type Status = "reachable" | "unknown" | "unreachable_call" | "safe_usage" | "imported_not_called" | "not_imported";

interface Frame { caller: string; callee: string; file: string; line: number; code: string }
interface Evidence { entry: string; chain: Frame[]; why: string }
interface Site extends Frame { why: string }
interface Result {
  id: string;
  aliases: string[];
  package: string;
  installed: string;
  fixed: string | null;
  severity: "critical" | "high" | "medium" | "low";
  summary: string;
  url: string | null;
  status: Status;
  status_text: string;
  vex: { status: string; justification: string | null };
  evidence: Evidence[];
  safe_sites: Site[];
  dead_sites: Site[];
  imported_in: string[];
  triggers: string[];
}
interface Report {
  id: string;
  tool_version: string;
  generated_at: string;
  project: string;
  summary: {
    dependencies: number;
    vulnerabilities: number;
    must_fix: number;
    noise: number;
    by_status: Record<Status, number>;
    files: number;
    functions: number;
    call_sites: number;
    entry_points: number;
  };
  entry_points: { name: string; function: string; file: string; line: number }[];
  results: Result[];
}
interface ReportItem { id: string; name: string; generated_at: string; must_fix: number; vulnerabilities: number }

const MUST_FIX: Status[] = ["reachable", "unknown"];
const REASON: Record<Status, string> = {
  reachable: "Your code reaches it",
  unknown: "No function data, so treat as reachable",
  unreachable_call: "Only called from dead code",
  safe_usage: "Called, but safely",
  imported_not_called: "Imported, vulnerable function never called",
  not_imported: "Never imported",
};

async function getJSON<T>(url: string): Promise<T> {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`${r.status} loading ${url}`);
  return r.json();
}

export default function App() {
  const [list, setList] = useState<ReportItem[] | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hash, setHash] = useState(window.location.hash);

  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  useEffect(() => {
    getJSON<{ reports: ReportItem[] }>("api/reports.json").then((d) => setList(d.reports)).catch((e) => setError(e.message));
  }, []);
  const rid = hash.replace(/^#\/?/, "") || list?.[0]?.id;
  useEffect(() => {
    if (!rid) return;
    getJSON<Report>(`api/reports/${rid}.json`).then(setReport).catch((e) => setError(e.message));
  }, [rid]);

  return (
    <>
      <header className="top">
        <a href="#/" className="brand">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="8.5" />
            <circle cx="12" cy="12" r="4" />
            <circle cx="12" cy="12" r="1.6" className="dot" />
          </svg>
          vulnreach
        </a>
        {list && list.length > 1 && (
          <select aria-label="Report" value={rid} onChange={(e) => (window.location.hash = `#/${e.target.value}`)}>
            {list.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}, {new Date(r.generated_at).toLocaleDateString()}
              </option>
            ))}
          </select>
        )}
      </header>
      <main>
        {error && <p className="notice">Couldn't load reports: {error}. Is `vulnreach serve` running?</p>}
        {list?.length === 0 && (
          <section className="empty">
            <h1>Nothing scanned yet</h1>
            <p>
              Run <code>vulnreach demo</code>, or <code>vulnreach scan path/to/your/project</code>, then reload.
            </p>
          </section>
        )}
        {report && <ReportView r={report} />}
      </main>
    </>
  );
}

function ReportView({ r }: { r: Report }) {
  const fix = r.results.filter((x) => MUST_FIX.includes(x.status));
  const quiet = r.results.filter((x) => !MUST_FIX.includes(x.status));
  const [open, setOpen] = useState<string | null>(fix[0]?.id ?? null);
  const s = r.summary;

  return (
    <>
      <section className="hero">
        <p className="project">
          {r.project}, {s.dependencies} pinned dependencies
        </p>
        <h1>
          <span className="all">{s.vulnerabilities} known vulnerabilities.</span>{" "}
          <span className="real">{s.must_fix === 0 ? "None" : s.must_fix} can actually be reached.</span>
        </h1>
        <p className="lede">
          vulnreach followed every call from your {s.entry_points} entry points through {s.call_sites} call sites in{" "}
          {s.files} files. {s.noise > 0 && <>The other {s.noise} can't be triggered by your code, and the VEX file below says so with evidence, so scanners stop raising them.</>}
        </p>
        <Sieve results={r.results} />
        <div className="actions">
          <button className="btn" onClick={() => downloadVex(r)}>
            Download VEX
          </button>
          <span className="muted small">OpenVEX, accepted by Trivy, Grype and Dependency-Track</span>
        </div>
      </section>

      <section className="block" aria-labelledby="fix-h">
        <h2 id="fix-h">Fix now</h2>
        <p className="muted">Each of these runs inside your app. Open one to see the exact path from a request to the vulnerable code.</p>
        <ol className="vulns">
          {fix.map((x) => (
            <VulnRow key={x.id} x={x} open={open === x.id} onToggle={() => setOpen(open === x.id ? null : x.id)} />
          ))}
        </ol>
        {fix.length === 0 && <p className="good">Nothing to fix urgently. Upgrade on your normal schedule.</p>}
      </section>

      <section className="block" aria-labelledby="q-h">
        <h2 id="q-h">Safe to suppress</h2>
        <p className="muted">Present in your dependencies, but your code can't trigger them. Here's why, line by line.</p>
        <ol className="quiet">
          {quiet.map((x) => (
            <QuietRow key={x.id} x={x} />
          ))}
        </ol>
      </section>

      <section className="block" aria-labelledby="e-h">
        <h2 id="e-h">Where execution starts</h2>
        <p className="muted">Reachability is measured from these entry points. Import-time code in every module counts too.</p>
        <ul className="entries">
          {r.entry_points.map((e) => (
            <li key={e.function}>
              <span className="entry-name">{e.name}</span>
              <code>
                {e.file}:{e.line}
              </code>
            </li>
          ))}
        </ul>
      </section>
      <footer className="foot muted small">
        Generated {new Date(r.generated_at).toLocaleString()} by vulnreach {r.tool_version}. Static analysis: dynamic
        imports, reflection and code paths built at runtime can hide calls. A reachable finding shows a real call path in
        your code; a "not reachable" verdict is strong evidence, not proof.
      </footer>
    </>
  );
}

function Sieve({ results }: { results: Result[] }) {
  return (
    <div className="sieve">
      <ul aria-label="Each vulnerability, coloured by verdict">
        {results.map((x) => (
          <li key={x.id} className={`cell st-${x.status}`} title={`${x.id}: ${REASON[x.status]}`}>
            <span className="cell-pkg">{x.package}</span>
            <span className="cell-id">{x.id}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function VulnRow({ x, open, onToggle }: { x: Result; open: boolean; onToggle: () => void }) {
  return (
    <li className={`vuln sev-${x.severity}${open ? " open" : ""}`}>
      <button className="vuln-head" onClick={onToggle} aria-expanded={open}>
        <span className="sev">{x.severity}</span>
        <span className="v-title">
          <strong>{x.package}</strong> {x.summary.replace(/`/g, "")}
        </span>
        <span className="v-id">{x.id}</span>
      </button>
      {open && (
        <div className="vuln-body">
          {x.evidence.length === 0 ? (
            <p className="muted">{REASON[x.status]}. Imported in {x.imported_in.join(", ") || "unknown files"}.</p>
          ) : (
            x.evidence.slice(0, 3).map((ev, i) => <Trace key={i} ev={ev} />)
          )}
          <p className="fixline">
            Upgrade <code>{x.package}</code> from <code>{x.installed}</code> to <code>{x.fixed ?? "a fixed version"}</code>
            {x.url && (
              <>
                {" "}
                (<a href={x.url} target="_blank" rel="noreferrer">
                  advisory
                </a>
                )
              </>
            )}
          </p>
        </div>
      )}
    </li>
  );
}

function Trace({ ev }: { ev: Evidence }) {
  return (
    <figure className="trace">
      <figcaption>
        <span className="entry-pill">{ev.entry}</span>
        <span className="muted small">{ev.why.replace(/`/g, "")}</span>
      </figcaption>
      <ol className="frames">
        {ev.chain.map((f, i) => {
          const last = i === ev.chain.length - 1;
          return (
            <li key={i} className={last ? "frame hit" : "frame"}>
              <div className="loc">
                {f.file}:{f.line}
                <span className="fn">in {f.caller.split(".").slice(-2).join(".")}</span>
              </div>
              <pre>
                <Highlight code={f.code} needle={f.callee.split(".").pop()!.replace(/^\|/, "").replace(" filter", "")} />
              </pre>
              {last && <div className="hit-label">vulnerable call: {f.callee}</div>}
            </li>
          );
        })}
      </ol>
    </figure>
  );
}

function Highlight({ code, needle }: { code: string; needle: string }) {
  const i = needle ? code.indexOf(needle) : -1;
  if (i < 0) return <>{code}</>;
  return (
    <>
      {code.slice(0, i)}
      <mark>{needle}</mark>
      {code.slice(i + needle.length)}
    </>
  );
}

function QuietRow({ x }: { x: Result }) {
  const sites = x.safe_sites.length ? x.safe_sites : x.dead_sites;
  return (
    <li className={`q st-${x.status}`}>
      <div className="q-head">
        <span className="q-reason">{REASON[x.status]}</span>
        <span>
          <strong>{x.package}</strong> <span className="muted">{x.installed}</span>
        </span>
        <span className="v-id">{x.id}</span>
      </div>
      <p className="q-sum muted">{x.summary.replace(/`/g, "")}</p>
      {sites.length > 0 && (
        <ul className="sites">
          {sites.slice(0, 3).map((s, i) => (
            <li key={i}>
              <code>
                {s.file}:{s.line}
              </code>
              <pre>{s.code}</pre>
              <span className="small">{s.why.replace(/`/g, "")}</span>
            </li>
          ))}
        </ul>
      )}
      {x.status === "not_imported" && <p className="small muted">No file in the project imports {x.package}.</p>}
      {x.status === "imported_not_called" && (
        <p className="small muted">
          Imported in {x.imported_in.slice(0, 3).join(", ")}, but none of {x.triggers.join(", ")} is ever called.
        </p>
      )}
    </li>
  );
}

function downloadVex(r: Report) {
  const doc = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `https://openvex.dev/docs/vulnreach/${r.id}`,
    author: "vulnreach",
    timestamp: r.generated_at,
    version: 1,
    tooling: `vulnreach ${r.tool_version}`,
    statements: r.results.map((x) => ({
      vulnerability: { name: x.id, aliases: x.aliases },
      products: [{ "@id": `pkg:generic/${r.project}`, subcomponents: [{ "@id": `pkg:pypi/${x.package.toLowerCase()}@${x.installed}` }] }],
      status: x.vex.status,
      ...(x.vex.justification ? { justification: x.vex.justification, impact_statement: x.status_text } : {}),
      ...(x.vex.status === "affected" ? { action_statement: `Upgrade ${x.package} to ${x.fixed} or later.` } : {}),
    })),
  };
  const blob = new Blob([JSON.stringify(doc, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${r.project.replace(/[^a-z0-9]+/gi, "-").replace(/^-+|-+$/g, "")}.openvex.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}
