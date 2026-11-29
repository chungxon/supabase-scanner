import { useMemo, useState } from "react";
import {
  scanProject,
  classifyApiKey,
  formatForAI,
  scanLimits,
  SEVERITY_RANK,
  type FetchLike,
  type Finding,
  type ScanReport,
  type Severity,
} from "@supabase-scanner/core";
import { ThemeToggle } from "./ThemeToggle";

type Status = "idle" | "scanning" | "done" | "error";

const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OK"];

function SeverityChip({ severity }: { severity: Severity }) {
  return <span className={`chip sev-${severity}`}>{severity}</span>;
}

function AiExport({ report }: { report: ScanReport }) {
  const prompt = useMemo(() => formatForAI(report), [report]);
  const [copied, setCopied] = useState(false);
  const [open, setOpen] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(prompt);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard blocked: reveal the text so the user can select and copy it.
      setOpen(true);
    }
  }

  return (
    <section className="ai-export">
      <div className="ai-head">
        <div>
          <div className="finding-title">Get fixes from an AI</div>
          <p className="muted small">
            Copy a findings-only analysis to paste into ChatGPT, Claude, or any
            assistant. No key, e-mails, or row contents are included.
          </p>
        </div>
        <button className="scan" onClick={copy}>
          {copied ? "Copied ✓" : "Copy for AI"}
        </button>
      </div>
      <button className="link-btn small" onClick={() => setOpen((o) => !o)}>
        {open ? "Hide preview" : "Preview"}
      </button>
      {open && <pre className="ai-preview">{prompt}</pre>}
    </section>
  );
}

function Limits({ report }: { report: ScanReport }) {
  const limits = scanLimits(report);
  if (limits.length === 0) return null;
  return (
    <section className="limits">
      <div className="finding-title">Not covered by this scan</div>
      <ul className="muted small">
        {limits.map((limit) => (
          <li key={limit}>{limit}</li>
        ))}
      </ul>
    </section>
  );
}

function ReportView({ report }: { report: ScanReport }) {
  const sorted = useMemo(
    () =>
      [...report.findings].sort(
        (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
      ),
    [report],
  );
  const counts = useMemo(() => {
    const c: Record<Severity, number> = {
      CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, OK: 0,
    };
    for (const f of report.findings) c[f.severity]++;
    return c;
  }, [report]);

  return (
    <section className="report">
      <div className="report-head">
        <div>
          <div className="muted">Target</div>
          <div className="mono">{report.baseUrl}</div>
        </div>
        <div>
          <div className="muted">Key</div>
          <div className="mono">
            {report.keyInfo.keyType} / {report.keyInfo.role}
          </div>
        </div>
        <div>
          <div className="muted">Overall</div>
          <SeverityChip severity={report.overall} />
        </div>
      </div>

      <div className="counts">
        {SEVERITIES.map((s) => (
          <span key={s} className="count">
            <span className={`dot sev-${s}`} /> {s} {counts[s]}
          </span>
        ))}
      </div>

      <ul className="findings">
        {sorted.map((f: Finding, i: number) => (
          <li key={`${f.ruleId}-${i}`} className="finding">
            <SeverityChip severity={f.severity} />
            <div className="finding-body">
              <div className="finding-title">{f.title}</div>
              {f.detail && <div className="muted">{f.detail}</div>}
              {f.evidence && "tables" in f.evidence ? (
                <div className="mono small">
                  {(f.evidence.tables as string[]).join(", ")}
                </div>
              ) : null}
            </div>
          </li>
        ))}
      </ul>

      <Limits report={report} />

      <AiExport report={report} />
    </section>
  );
}

export function App() {
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  const [tables, setTables] = useState("");
  const [attested, setAttested] = useState(false);
  const [status, setStatus] = useState<Status>("idle");
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  const keyInfo = useMemo(
    () => (key.trim() ? classifyApiKey(key) : null),
    [key],
  );
  const isFullAccess = keyInfo?.role === "service_role";
  const canScan =
    url.trim() !== "" &&
    key.trim() !== "" &&
    attested &&
    !isFullAccess &&
    status !== "scanning";

  async function onScan() {
    setStatus("scanning");
    setError(null);
    setReport(null);
    try {
      const result = await scanProject({
        url,
        token: key,
        fetch: window.fetch.bind(window) as unknown as FetchLike,
        includeSamples: true,
        tables: tables.split(","),
      });
      setReport(result);
      setStatus("done");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setStatus("error");
    }
  }

  return (
    <main className="app">
      <ThemeToggle />
      <header className="hero">
        <p className="small">
          <a href="./">← Home</a>
        </p>
        <h1>Supabase Security Scanner</h1>
        <p className="muted">
          Scan a project you own for exposed keys, missing RLS, and data
          exposure. The scan runs in your browser. Your key goes only to your
          Supabase project, never to us.
        </p>
      </header>

      <section className="card">
        <label className="field">
          <span>Project URL</span>
          <input
            type="text"
            inputMode="url"
            placeholder="https://xxxx.supabase.co"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </label>

        <label className="field">
          <span>API key (publishable / anon)</span>
          <input
            type="password"
            placeholder="sb_publishable_... or the anon key"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </label>

        <label className="field">
          <span>Table names (optional)</span>
          <input
            type="text"
            placeholder="orders, profiles"
            value={tables}
            onChange={(e) => setTables(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </label>

        {isFullAccess && (
          <div className="warn">
            This looks like a full-access key (service_role / sb_secret_). Do not
            paste a full-access key into any web tool. Use the CLI locally
            instead.
          </div>
        )}

        <label className="attest">
          <input
            type="checkbox"
            checked={attested}
            onChange={(e) => setAttested(e.target.checked)}
          />
          <span>I own this project or am authorized to test it.</span>
        </label>

        <button className="scan" disabled={!canScan} onClick={onScan}>
          {status === "scanning" ? "Scanning…" : "Run scan"}
        </button>

        {status === "error" && (
          <div className="warn">Scan failed: {error}</div>
        )}
      </section>

      {report && <ReportView report={report} />}

      <footer className="muted small">
        Open source. No analytics on this page. Connects only to Supabase. ·{" "}
        <a href="privacy.html">Privacy & Terms</a>
      </footer>
    </main>
  );
}
