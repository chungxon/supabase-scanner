import type { ReactNode } from "react";
import { ThemeToggle } from "./ThemeToggle";
import { GITHUB_PRIVACY_URL, ISSUES_URL, LICENSE_URL, SECURITY_URL } from "./links";

function Ext({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer">
      {children}
    </a>
  );
}

export function Privacy() {
  return (
    <main className="app">
      <ThemeToggle />
      <header className="hero">
        <p className="small">
          <a href="./">← Home</a>
        </p>
        <h1>Privacy & Terms</h1>
        <p className="muted">Last updated 2026-11-29.</p>
      </header>

      <section className="lsection">
        <h2>Privacy</h2>
        <p>
          This tool collects nothing. There is no account, no cookie, no
          analytics, and no server of ours.
        </p>
        <ul className="promise">
          <li>
            The URL and key you enter stay in this tab's memory. This page never
            saves them; they are gone when you close or reload it.
          </li>
          <li>
            The scan runs in your browser and sends requests only to the
            Supabase project you enter.
          </li>
          <li>
            "Copy for AI" only copies text to your clipboard. What you paste
            into an AI falls under that AI's terms.
          </li>
          <li>Your theme choice is saved in your browser and never leaves it.</li>
          <li>
            The CLI and MCP server run on your machine, send no telemetry, and
            contact only the project URL you give. The MCP server hands
            findings, never row values, to your AI client.
          </li>
          <li>
            This site is hosted on GitHub Pages. GitHub may log visits, such as
            IP addresses: see the{" "}
            <Ext href={GITHUB_PRIVACY_URL}>GitHub Privacy Statement</Ext>.
          </li>
        </ul>
      </section>

      <section className="lsection">
        <h2>Terms of use</h2>
        <ul className="promise">
          <li>
            Scan only projects you own or are explicitly authorized to test.
            Unauthorized scanning may break the law or a provider's terms.
          </li>
          <li>You are responsible for the scans you run and how you use the results.</li>
          <li>
            A clean scan does not prove a project is secure. It covers only the
            checks listed on the home page.
          </li>
          <li>
            The software is provided as is, without warranty, under the{" "}
            <Ext href={LICENSE_URL}>BSD-3-Clause license</Ext>.
          </li>
        </ul>
      </section>

      <section className="lsection">
        <h2>Contact</h2>
        <p className="muted">
          Questions: <Ext href={ISSUES_URL}>GitHub Issues</Ext>. Vulnerabilities:
          see the <Ext href={SECURITY_URL}>security policy</Ext>.
        </p>
      </section>
    </main>
  );
}
