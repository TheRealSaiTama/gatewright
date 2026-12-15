import React, { useState } from "react";
import {
  ArrowRight,
  DoorOpen,
  KeyRound,
  Moon,
  Play,
  ShieldCheck,
  Sparkles,
  Sun,
} from "lucide-react";
import type { FindingsResponse, TaskSummary, ThemeMode } from "../types";

interface Props {
  theme: ThemeMode;
  onToggleTheme: () => void;
  tasks: TaskSummary[];
  findings: FindingsResponse | null;
  mode: "repo" | "url";
  onChangeMode: (m: "repo" | "url") => void;
  target: string;
  onChangeTarget: (t: string) => void;
  onLaunch: () => void;
  launching: boolean;
  launchError: string | null;
  onEnterConsole: () => void;
  onOpenGatehouse: () => void;
  onOpenSpec?: () => void;
}

const WITTY_ASIDES = [
  "Spoiler: putting API keys in a file named config_backup_final_2.py still leaks them.",
  "Other scanners scream '500 CRITICALS!' and go to lunch. We actually check if any of them are real.",
  "No, you cannot scan your rival's SaaS. Gate 1 checks your keys at the door.",
  "If our Skeptic Agent can't reproduce a bug from scratch, it gets demoted to the fluff drawer.",
];

export const LandingPage: React.FC<Props> = ({
  theme,
  onToggleTheme,
  tasks,
  findings,
  mode,
  onChangeMode,
  target,
  onChangeTarget,
  onLaunch,
  launching,
  launchError,
  onEnterConsole,
  onOpenGatehouse,
  onOpenSpec,
}) => {
  const [asideIdx, setAsideIdx] = useState(0);
  const confirmedTotal = findings?.confirmed_total ?? 80;
  const appendixTotal = findings?.appendix_total ?? 477;
  const rawTotal = confirmedTotal + appendixTotal;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
      {/* Top Porch Navigation */}
      <header
        className="glass-panel"
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 14,
          padding: "16px 24px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div
            className="neu-btn"
            style={{ width: 42, height: 42, padding: 0, borderRadius: 14, cursor: "default" }}
            aria-hidden="true"
          >
            <svg width="24" height="24" viewBox="0 0 64 64" fill="none">
              <path
                d="M10 31L32 13L54 31"
                stroke="var(--terracotta)"
                strokeWidth="4.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d="M18 28V50H46V28"
                stroke="var(--text-main)"
                strokeWidth="4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d="M27 50V37C27 34.2 29.2 32 32 32C34.8 32 37 34.2 37 37V50"
                stroke="var(--sage)"
                strokeWidth="4"
                strokeLinecap="round"
              />
            </svg>
          </div>
          <div>
            <strong className="display-title" style={{ fontSize: "1.3rem" }}>
              Gatewright
            </strong>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Security audits that bring receipts, not drama
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          {onOpenSpec && (
            <button type="button" className="neu-btn" onClick={onOpenSpec}>
              <span>Product Spec (/landing)</span>
            </button>
          )}
          <button type="button" className="neu-btn" onClick={onToggleTheme}>
            {theme === "daylight" ? <Moon size={15} /> : <Sun size={15} />}
            <span>{theme === "daylight" ? "Evening Hearth" : "Daylight Stone"}</span>
          </button>
          <button type="button" className="neu-btn primary" onClick={onEnterConsole}>
            <DoorOpen size={15} />
            <span>
              Enter Bungalow ({tasks.length > 0 ? `${confirmedTotal} verified` : "Dashboard"})
            </span>
          </button>
        </div>
      </header>

      {/* Hero Card */}
      <section
        className="glass-panel"
        style={{
          padding: "clamp(28px, 4vw, 48px)",
          display: "flex",
          flexDirection: "column",
          gap: 22,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12, alignItems: "center" }}>
          <span
            className="pill pill-high"
            style={{ fontSize: 11.5, padding: "5px 12px", cursor: "pointer" }}
            onClick={() => setAsideIdx((i) => (i + 1) % WITTY_ASIDES.length)}
            title="Click for another hot take"
          >
            <Sparkles size={12} />
            <span>Plain-English Security · Click for reality check</span>
          </span>
          <span className="pill pill-confirmed">
            Live Demo Loaded · {confirmedTotal} real issues filtered from {rawTotal} noisy alerts
          </span>
        </div>

        <div style={{ maxWidth: 880 }}>
          <h1
            className="display-title"
            style={{ fontSize: "clamp(2.1rem, 4.4vw, 3.35rem)", lineHeight: 1.08 }}
          >
            Stop guessing if your app is actually broken or if the scanner is just dramatic.
          </h1>
          <p
            style={{
              margin: "16px 0 0",
              fontSize: "clamp(1rem, 1.4vw, 1.15rem)",
              lineHeight: 1.65,
              color: "var(--text-secondary)",
            }}
          >
            <strong>Gatewright</strong> is a security house for your code and websites. Paste a GitHub repo or a domain you control—our agents hunt for leaked passwords, reachable bugs, and misconfigurations, then a separate{" "}
            <strong>Skeptic Agent</strong> re-checks every single claim so you only deal with issues that actually work.
          </p>
        </div>

        {/* Sarcastic Reality Check Banner */}
        <div
          className="glass-panel glass-panel-tight"
          style={{
            boxShadow: "none",
            background: "var(--terracotta-soft)",
            borderColor: "rgba(200, 100, 70, 0.28)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-main)" }}>
            “{WITTY_ASIDES[asideIdx]}”
          </span>
          <button
            type="button"
            className="neu-btn"
            style={{ padding: "5px 11px", fontSize: 11.5 }}
            onClick={() => setAsideIdx((i) => (i + 1) % WITTY_ASIDES.length)}
          >
            Another excuse?
          </button>
        </div>

        {/* Interactive Front Porch Audit Launcher */}
        <div
          className="glass-panel glass-panel-tight"
          style={{
            boxShadow: "none",
            display: "flex",
            flexDirection: "column",
            gap: 14,
            padding: 20,
          }}
        >
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            <div className="neu-track">
              <button
                type="button"
                className={`neu-tab ${mode === "repo" ? "active" : ""}`}
                onClick={() => onChangeMode("repo")}
              >
                Check my GitHub Repo
              </button>
              <button
                type="button"
                className={`neu-tab ${mode === "url" ? "active" : ""}`}
                onClick={() => onChangeMode("url")}
              >
                Check my Website
              </button>
            </div>

            <input
              aria-label="Paste repo or website URL"
              className="neu-input"
              style={{ flex: 1, minWidth: 260 }}
              value={target}
              onChange={(e) => onChangeTarget(e.target.value)}
              placeholder={
                mode === "repo"
                  ? "https://github.com/your-name/your-app"
                  : "https://your-owned-site.com"
              }
            />

            <button
              type="button"
              className="neu-btn primary"
              disabled={launching || !target.trim()}
              onClick={onLaunch}
            >
              <Play size={14} />
              <span>{launching ? "Opening the door..." : "Check This Now"}</span>
            </button>
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
            <span style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              {mode === "repo"
                ? "Read-only shallow copy. We never run your repo's npm/pip scripts on the host."
                : "Website checks require Gate 1 ID verification first—we don't scan strangers' sites."}
            </span>

            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              {mode === "url" && (
                <button
                  type="button"
                  className="neu-btn"
                  style={{ fontSize: 12.5 }}
                  onClick={onOpenGatehouse}
                >
                  <KeyRound size={14} />
                  <span>Prove Site Ownership</span>
                </button>
              )}
              <button
                type="button"
                className="neu-btn"
                style={{ fontSize: 12.5 }}
                onClick={onEnterConsole}
              >
                <span>Peek Inside Live Demo ({confirmedTotal} Confirmed)</span>
                <ArrowRight size={14} />
              </button>
            </div>
          </div>

          {launchError && (
            <div style={{ color: "var(--crimson)", fontSize: 13, fontWeight: 600 }}>
              {launchError}
            </div>
          )}
        </div>
      </section>

      {/* The Two Gates Explained for Humans */}
      <div className="bento-grid">
        <section className="glass-panel interactive col-6" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="section-label">
              <KeyRound size={14} /> Gate 1 · Ownership Check
            </span>
            <span className="pill pill-info">“Show ID at the door”</span>
          </div>
          <h2 className="display-title" style={{ fontSize: "1.4rem" }}>
            We don’t attack websites you don’t own.
          </h2>
          <p style={{ margin: 0, fontSize: 14, color: "var(--text-secondary)", lineHeight: 1.6 }}>
            Before Gatewright sends a single packet to a website, you prove it’s yours by placing a one-time token in your DNS, a <code>/.well-known/gatewright.txt</code> file, or a homepage meta tag. No valid signed pass? The tool layer physically refuses the request.
          </p>
          <div style={{ marginTop: "auto", paddingTop: 6 }}>
            <button type="button" className="neu-btn" onClick={onOpenGatehouse}>
              Open the Gatehouse Wizard
            </button>
          </div>
        </section>

        <section className="glass-panel interactive col-6" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="section-label">
              <ShieldCheck size={14} /> Gate 2 · Evidence Gate
            </span>
            <span className="pill pill-confirmed">“Pics or it didn’t happen”</span>
          </div>
          <h2 className="display-title" style={{ fontSize: "1.4rem" }}>
            No hallucinated bugs. Every alert has a receipt.
          </h2>
          <p style={{ margin: 0, fontSize: 14, color: "var(--text-secondary)", lineHeight: 1.6 }}>
            Standard scanners love panicking over test files and dead code. On our Juice Shop demo, scanners screamed <strong>{rawTotal} times</strong>—our independent Validator binned <strong>{appendixTotal}</strong> of them to the Appendix and kept only the <strong>{confirmedTotal}</strong> issues with verified proof.
          </p>
          <div style={{ marginTop: "auto", paddingTop: 6 }}>
            <button type="button" className="neu-btn" onClick={onEnterConsole}>
              See the {confirmedTotal} Verified Receipts
            </button>
          </div>
        </section>
      </div>

      {/* 3-Step Plain English Walkthrough */}
      <div className="bento-grid">
        <article className="glass-panel col-4" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <span className="section-label">01 · Padded Room Checkout</span>
          <h3 className="display-title" style={{ fontSize: "1.15rem" }}>
            Look, don’t execute
          </h3>
          <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)", lineHeight: 1.55 }}>
            Your code is copied read-only with git hooks turned off. Even if a repo tries hiding malicious install scripts or prompt injections in a README, they stay locked in untrusted data boxes.
          </p>
        </article>

        <article className="glass-panel col-4" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <span className="section-label">02 · The Bungalow Crew</span>
          <h3 className="display-title" style={{ fontSize: "1.15rem" }}>
            Map first, then poke
          </h3>
          <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)", lineHeight: 1.55 }}>
            A Planner builds a floorplan of your files, dependencies, and web endpoints, then sends Workers only to corners nobody checked yet—tracing whether outsiders can actually reach dangerous code.
          </p>
        </article>

        <article className="glass-panel col-4" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <span className="section-label">03 · The Skeptic Re-check</span>
          <h3 className="display-title" style={{ fontSize: "1.15rem" }}>
            Fresh eyes, zero bias
          </h3>
          <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)", lineHeight: 1.55 }}>
            A brand-new Validator agent—with zero access to the first agent’s excuses—replays the exact file/line check or HTTP request. Only proven issues make the front page.
          </p>
        </article>
      </div>
    </div>
  );
};
