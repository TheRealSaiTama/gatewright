import React from "react";
import { Moon, Play, RefreshCw, ShieldAlert, Sun } from "lucide-react";
import type { ScopeArtifact, TaskSummary, ThemeMode } from "../types";

interface Props {
  theme: ThemeMode;
  onToggleTheme: () => void;
  tasks: TaskSummary[];
  selectedTaskId: string;
  onSelectTask: (id: string) => void;
  onRefresh: () => void;
  mode: "repo" | "url";
  onChangeMode: (m: "repo" | "url") => void;
  target: string;
  onChangeTarget: (t: string) => void;
  selectedScanners: string[];
  onToggleScanner: (name: string) => void;
  attachedScope: ScopeArtifact | null;
  onOpenGatehouse: () => void;
  onOpenPorch: () => void;
  onOpenSpec?: () => void;
  onLaunch: () => void;
  launching: boolean;
  launchError: string | null;
  sseConnected: boolean;
}

const ALL_SCANNERS = ["gitleaks", "semgrep", "trivy", "osv-scanner"];

export const BungalowHeader: React.FC<Props> = ({
  theme,
  onToggleTheme,
  tasks,
  selectedTaskId,
  onSelectTask,
  onRefresh,
  mode,
  onChangeMode,
  target,
  onChangeTarget,
  selectedScanners,
  onToggleScanner,
  attachedScope,
  onOpenGatehouse,
  onOpenPorch,
  onOpenSpec,
  onLaunch,
  launching,
  launchError,
  sseConnected,
}) => {
  const activeTask = tasks.find((t) => t.id === selectedTaskId) || null;
  const isRunning = activeTask?.status === "running" || sseConnected;

  return (
    <header className="glass-panel" style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 14,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          {/* Architectural Bungalow Crest */}
          <div
            className="neu-btn"
            style={{ width: 48, height: 48, padding: 0, borderRadius: 16, cursor: "default" }}
            aria-hidden="true"
          >
            <svg width="28" height="28" viewBox="0 0 64 64" fill="none">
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
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <h1 className="display-title" style={{ fontSize: "1.55rem" }}>
                Gatewright
              </h1>
              <span className={`pill pill-${activeTask?.status || "completed"}`}>
                <span className={`pulse-dot ${isRunning ? "running" : ""}`} />
                {isRunning ? "Agents Working" : activeTask ? activeTask.status : "Ready"}
              </span>
            </div>
            <div style={{ fontSize: 12.5, color: "var(--text-muted)", marginTop: 2 }}>
              The Security Bungalow · Checks your code &amp; sites without crying wolf
            </div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <button className="neu-btn" type="button" onClick={onOpenPorch} title="Back to Front Porch landing page">
            <span>Front Porch</span>
          </button>
          {onOpenSpec && (
            <button className="neu-btn" type="button" onClick={onOpenSpec} title="Open product landing page (/landing)">
              <span>/landing</span>
            </button>
          )}
          <select
            aria-label="Select audit task"
            className="neu-select"
            style={{ minWidth: 250, maxWidth: 340 }}
            value={selectedTaskId}
            onChange={(e) => onSelectTask(e.target.value)}
          >
            {tasks.length === 0 ? (
              <option value="">No audit tasks recorded yet</option>
            ) : (
              tasks.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.mode.toUpperCase()} · {t.target.replace(/^https?:\/\//, "").slice(0, 34)} ({t.status})
                </option>
              ))
            )}
          </select>

          <button className="neu-btn" type="button" onClick={onRefresh} title="Refresh tasks">
            <RefreshCw size={15} />
            <span>Sync</span>
          </button>

          <button
            className="neu-btn"
            type="button"
            onClick={onToggleTheme}
            title="Switch Daylight Limestone / Evening Hearth theme"
          >
            {theme === "daylight" ? <Moon size={15} /> : <Sun size={15} />}
            <span>{theme === "daylight" ? "Evening Hearth" : "Daylight Stone"}</span>
          </button>
        </div>
      </div>

      {/* Veranda Launch Porch */}
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 12,
          paddingTop: 14,
          borderTop: "1px solid var(--glass-border-subtle)",
        }}
      >
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <div className="neu-track" role="group" aria-label="Audit mode">
            <button
              type="button"
              className={`neu-tab ${mode === "repo" ? "active" : ""}`}
              onClick={() => onChangeMode("repo")}
            >
              GitHub Repo
            </button>
            <button
              type="button"
              className={`neu-tab ${mode === "url" ? "active" : ""}`}
              onClick={() => onChangeMode("url")}
            >
              Owned Website
            </button>
          </div>

          <input
            aria-label="Audit target"
            className="neu-input"
            style={{ flex: 1, minWidth: 260 }}
            value={target}
            onChange={(e) => onChangeTarget(e.target.value)}
            placeholder={
              mode === "repo"
                ? "https://github.com/org/repo or local git path"
                : "https://your-owned-app.example.com"
            }
          />

          <button
            type="button"
            className="neu-btn primary"
            disabled={launching || !target.trim()}
            onClick={onLaunch}
          >
            <Play size={14} />
            <span>{launching ? "Starting..." : "Run Check"}</span>
          </button>
        </div>

        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          {mode === "repo" ? (
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <span className="section-label">Scanners:</span>
              {ALL_SCANNERS.map((name) => {
                const on = selectedScanners.includes(name);
                return (
                  <button
                    key={name}
                    type="button"
                    className={`neu-tab ${on ? "active" : ""}`}
                    style={{ padding: "5px 11px", fontSize: 12 }}
                    onClick={() => onToggleScanner(name)}
                  >
                    {name}
                  </button>
                );
              })}
            </div>
          ) : (
            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              {attachedScope ? (
                <span className="pill pill-confirmed">
                  Signed Scope Ready · {attachedScope.allowed_hosts.join(", ")} ({attachedScope.rate_limit_rps} rps)
                </span>
              ) : (
                <span className="pill pill-blocked">
                  <ShieldAlert size={12} />
                  No signed scope attached — Ownership Gate will block packets
                </span>
              )}
              <button
                type="button"
                className="neu-btn"
                style={{ padding: "6px 12px", fontSize: 12 }}
                onClick={onOpenGatehouse}
              >
                Open Gatehouse Wizard
              </button>
            </div>
          )}

          {launchError && (
            <span style={{ color: "var(--crimson)", fontSize: 12.5, fontWeight: 600 }}>
              {launchError}
            </span>
          )}
        </div>
      </div>
    </header>
  );
};
