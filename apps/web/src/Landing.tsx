import type { ReactNode } from "react";
import { ThemeToggle } from "./ThemeToggle";
import { REPO } from "./links";

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="lcard">
      <div className="lcard-title">{title}</div>
      <p className="muted small">{children}</p>
    </div>
  );
}

const reducedMotion =
  typeof window !== "undefined" &&
  window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true;

export function Landing() {
  return (
    <main className="app landing">
      <ThemeToggle />
      <header className="lhero">
        <h1>Supabase Security Scanner</h1>
        <p className="lead muted">
          Find exposed keys, missing RLS, and data exposure in a Supabase
          project you own. The scan runs in your browser; your key goes only to
          your own project.
        </p>
        <div className="cta-row">
          <a className="scan" href="app.html">
            Scan your project →
          </a>
          <a className="btn-ghost" href={REPO} target="_blank" rel="noreferrer">
            View on GitHub
          </a>
        </div>
      </header>

      <section className="lsection" id="demo">
        <figure className="demo">
          <video
            src="demo.mp4"
            poster="demo-poster.jpg"
            width={1280}
            height={800}
            autoPlay={!reducedMotion}
            muted
            loop
            playsInline
            controls
            preload="metadata"
          />
          <figcaption className="muted small">
            Made-up data: a leaky project, then a locked-down one.
          </figcaption>
        </figure>
      </section>

      <section className="lsection">
        <h2>Your key stays with you</h2>
        <ul className="promise">
          <li>The scan runs fully client-side. Nothing reaches a server except your own project.</li>
          <li>A strict CSP limits the page to Supabase hosts. No third-party scripts, no analytics.</li>
          <li>Open source, so the promise is checkable.</li>
          <li>Full-access keys (service_role / sb_secret_) are refused here; use the CLI.</li>
        </ul>
      </section>

      <section className="lsection">
        <h2>What it checks</h2>
        <div className="lgrid">
          <Card title="Keys">
            anon / publishable is public by design, not an auto-flag. A
            full-access key is caught and refused.
          </Card>
          <Card title="RLS & rows">
            Flags a public key that can read rows. Exact counts, never a
            raw-data export.
          </Card>
          <Card title="Storage">
            Lists buckets a public key can see and surfaces public ones.
          </Card>
          <Card title="Auth">
            Reads public settings for disabled e-mail / phone confirmation and
            open admin endpoints.
          </Card>
        </div>
      </section>

      <section className="lsection">
        <h2>Three surfaces, one engine</h2>
        <div className="lgrid">
          <Card title="Web">This page. Publishable / anon key, in the browser.</Card>
          <Card title="CLI">
            For local power users, CI, and cron. Any key, read from the
            environment.
          </Card>
          <Card title="MCP">
            A local tool your AI agent can call. Findings only, no raw rows.
          </Card>
        </div>
        <p className="muted small">
          CLI and MCP setup are in the{" "}
          <a href={REPO} target="_blank" rel="noreferrer">
            README
          </a>
          .
        </p>
      </section>

      <footer className="muted small">
        Authorized self-audit only. Scan projects you own or are explicitly
        authorized to test. ·{" "}
        <a href={REPO} target="_blank" rel="noreferrer">
          Source
        </a>{" "}
        · <a href="privacy.html">Privacy & Terms</a>
      </footer>
    </main>
  );
}
