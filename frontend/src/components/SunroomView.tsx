import React, { useMemo, useState } from "react";
import { Activity, CheckCircle2, Lock, Radio, ShieldCheck, Target } from "lucide-react";
import type { FindingsResponse, GraphResponse, Severity, StreamEvent } from "../types";

interface Props {
  graph: GraphResponse | null;
  findings: FindingsResponse | null;
  events: StreamEvent[];
  onInspectVault: (severity?: Severity) => void;
  onOpenBlueprint: () => void;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "var(--crimson)",
  high: "var(--terracotta)",
  medium: "var(--amber)",
  low: "var(--slate)",
  info: "var(--text-muted)",
};

export const SunroomView: React.FC<Props> = ({
  graph,
  findings,
  events,
  onInspectVault,
  onOpenBlueprint,
}) => {
  const [treeTab, setTreeTab] = useState<"tree" | "sse">("tree");

  const confirmed = findings?.confirmed || [];
  const appendix = findings?.appendix || [];
  const total = confirmed.length + appendix.length;
  const confirmedRatio = total > 0 ? Math.round((confirmed.length / total) * 100) : 0;

  const sevCounts = useMemo(() => {
    const map: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const f of confirmed) {
      map[f.severity] = (map[f.severity] || 0) + 1;
    }
    return map;
  }, [confirmed]);

  const coverage = graph?.coverage || [];
  const coveredCount = coverage.filter((c) => c.status === "covered").length;
  const coveragePct = coverage.length > 0 ? Math.round((coveredCount / coverage.length) * 100) : 0;

  const intents = (graph?.nodes || []).filter((n) => n.kind === "intent");
  const facts = (graph?.nodes || []).filter((n) => n.kind === "fact");
  const scannerRuns = (graph?.activity || []).filter((a) => a.action === "tool_call");
  const httpCalls = (graph?.activity || []).filter((a) => a.action === "http_call");

  // SVG Ring math
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (circumference * confirmedRatio) / 100;

  return (
    <div className="bento-grid">
      {/* Tile 1: Evidence Gate Radial Gauge */}
      <section className="glass-panel interactive col-4" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <ShieldCheck size={14} /> Real Trouble vs Scanner Drama
          </span>
          <span className="pill pill-confirmed">{confirmedRatio}% actually proven</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          <svg width="112" height="112" viewBox="0 0 112 112" style={{ flexShrink: 0 }}>
            <circle
              cx="56"
              cy="56"
              r={radius}
              fill="none"
              stroke="var(--code-bg)"
              strokeWidth="11"
            />
            <circle
              cx="56"
              cy="56"
              r={radius}
              fill="none"
              stroke="var(--sage)"
              strokeWidth="11"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 56 56)"
              style={{ transition: "stroke-dashoffset 0.7s var(--ease-architectural)" }}
            />
            <text
              x="56"
              y="54"
              textAnchor="middle"
              fill="var(--text-main)"
              style={{ fontFamily: "var(--font-display)", fontSize: 22, fontWeight: 600 }}
            >
              {confirmed.length}
            </text>
            <text
              x="56"
              y="72"
              textAnchor="middle"
              fill="var(--text-muted)"
              style={{ fontSize: 10, fontWeight: 700, letterSpacing: "0.06em" }}
            >
              OF {total}
            </text>
          </svg>

          <div style={{ display: "flex", flexDirection: "column", gap: 6, flex: 1 }}>
            <div style={{ fontSize: 13.5, color: "var(--text-secondary)" }}>
              <strong>{confirmed.length}</strong> real issues verified with proof. The other <strong>{appendix.length}</strong> were test code, unreachable, or false alarms. You’re welcome.
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 4 }}>
              {(["critical", "high", "medium", "low"] as Severity[]).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => onInspectVault(sev)}
                  className={`pill pill-${sev}`}
                  style={{ cursor: "pointer" }}
                >
                  <span style={{ width: 6, height: 6, borderRadius: "50%", background: SEVERITY_COLORS[sev] }} />
                  {sev} {sevCounts[sev]}
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Tile 2: Dual Graph Footprint */}
      <section className="glass-panel interactive col-4" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <Target size={14} /> Rooms &amp; Clues Mapped
          </span>
          <button
            type="button"
            className="neu-btn"
            style={{ padding: "5px 10px", fontSize: 11.5 }}
            onClick={onOpenBlueprint}
          >
            See Floorplan
          </button>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
          <div className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
            <div className="section-label">Files &amp; Deps</div>
            <div className="metric-num" style={{ fontSize: "1.6rem", marginTop: 4 }}>
              {graph?.assets.length ?? 0}
            </div>
          </div>
          <div className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
            <div className="section-label">Clues</div>
            <div className="metric-num" style={{ fontSize: "1.6rem", marginTop: 4 }}>
              {graph?.nodes.length ?? 0}
            </div>
          </div>
          <div className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
            <div className="section-label">Links</div>
            <div className="metric-num" style={{ fontSize: "1.6rem", marginTop: 4 }}>
              {graph?.edges.length ?? 0}
            </div>
          </div>
        </div>

        <div>
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, marginBottom: 6, color: "var(--text-secondary)" }}>
            <span>Inspection checklist finished</span>
            <strong>{coveredCount} / {coverage.length} ({coveragePct}%)</strong>
          </div>
          <div style={{ height: 10, borderRadius: 999, background: "var(--neu-surface)", boxShadow: "var(--neu-pressed)", overflow: "hidden" }}>
            <div
              style={{
                width: `${coveragePct}%`,
                height: "100%",
                borderRadius: 999,
                background: "linear-gradient(90deg, var(--sage), var(--terracotta))",
                transition: "width 0.5s var(--ease-architectural)",
              }}
            />
          </div>
        </div>
      </section>

      {/* Tile 3: ToolProxy & Scanner Telemetry */}
      <section className="glass-panel interactive col-4" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <Activity size={14} /> Safety Guardrail Meter
          </span>
          <span className="pill pill-info">{graph?.task.phase || "idle"}</span>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
          <div className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
            <div className="section-label">Checks Run</div>
            <div className="metric-num" style={{ fontSize: "1.55rem", marginTop: 4 }}>
              {graph?.task.usage?.tool_calls ?? scannerRuns.length}
            </div>
          </div>
          <div className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
            <div className="section-label">Web Pokes / AI</div>
            <div className="metric-num" style={{ fontSize: "1.55rem", marginTop: 4 }}>
              {graph?.task.usage?.http_requests ?? 0} / {graph?.task.usage?.llm_tokens ?? 0}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {scannerRuns.slice(0, 4).map((act) => {
            const argv = Array.isArray(act.detail?.argv) ? act.detail.argv : [];
            const name = String(argv[0] || act.actor).replace(/\.exe$/i, "");
            const dur = act.detail?.duration_s;
            return (
              <span key={act.id} className="pill pill-completed">
                {name} {dur ? `${dur}s` : ""}
              </span>
            );
          })}
          {scannerRuns.length === 0 && httpCalls.length > 0 &&
            httpCalls.slice(0, 4).map((act) => (
              <span key={act.id} className="pill pill-completed">
                {String(act.detail?.method || "GET")} {String(act.detail?.status_code || "")}
              </span>
            ))}
          {scannerRuns.length === 0 && httpCalls.length === 0 && (
            <span style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              Deterministic seed telemetry will appear here once a task runs.
            </span>
          )}
        </div>
      </section>

      {/* Tile 4: Goals & Hard Constraints */}
      <section className="glass-panel col-5" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <CheckCircle2 size={14} /> House Rules &amp; Checklist
          </span>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            {graph?.goals.filter((g) => g.status === "proved").length ?? 0}/{graph?.goals.length ?? 0} done
          </span>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {(graph?.goals || []).map((g) => (
            <div
              key={g.id}
              className="glass-panel glass-panel-tight"
              style={{ boxShadow: "none", display: "flex", flexDirection: "column", gap: 6 }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                <strong style={{ fontSize: 13.5 }}>{g.title}</strong>
                <span className={`pill pill-${g.status}`}>{g.status}</span>
              </div>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{g.description}</div>
              {g.evidence_refs.length > 0 && (
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  evidence_refs: {g.evidence_refs.slice(0, 3).join(", ")}
                  {g.evidence_refs.length > 3 ? ` (+${g.evidence_refs.length - 3})` : ""}
                </div>
              )}
            </div>
          ))}
        </div>

        <div style={{ paddingTop: 8, borderTop: "1px solid var(--glass-border-subtle)", display: "flex", flexDirection: "column", gap: 6 }}>
          <span className="section-label">
            <Lock size={12} /> Rules the AI Cannot Bypass (Even if Tricked)
          </span>
          {(graph?.constraints || []).map((c) => (
            <div key={c.id} style={{ fontSize: 12, color: "var(--text-secondary)", display: "flex", gap: 8, alignItems: "baseline" }}>
              <span className="pill pill-info" style={{ flexShrink: 0 }}>{c.enforced_in}</span>
              <span>{c.rule}</span>
            </div>
          ))}
        </div>
      </section>

      {/* Tile 5: Live Agent Tree & SSE Stream */}
      <section className="glass-panel col-7" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <span className="section-label">
            <Radio size={14} /> Who’s Doing What Inside the House
          </span>
          <div className="neu-track">
            <button
              type="button"
              className={`neu-tab ${treeTab === "tree" ? "active" : ""}`}
              style={{ padding: "5px 11px", fontSize: 12 }}
              onClick={() => setTreeTab("tree")}
            >
              Agent Steps ({intents.length} jobs · {facts.length} clues)
            </button>
            <button
              type="button"
              className={`neu-tab ${treeTab === "sse" ? "active" : ""}`}
              style={{ padding: "5px 11px", fontSize: 12 }}
              onClick={() => setTreeTab("sse")}
            >
              Activity Stream ({events.length})
            </button>
          </div>
        </div>

        {treeTab === "tree" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, maxHeight: 380, overflowY: "auto" }}>
            {intents.length === 0 ? (
              <div style={{ color: "var(--text-muted)", fontSize: 13 }}>
                Launch or select a task to inspect planner intents and worker steps.
              </div>
            ) : (
              intents.map((intent) => (
                <div
                  key={intent.id}
                  className="glass-panel glass-panel-tight"
                  style={{ boxShadow: "none", display: "flex", flexDirection: "column", gap: 8 }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div>
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginRight: 8 }}>
                        #{intent.step_index} {intent.claimed_by || "planner"}
                      </span>
                      <strong style={{ fontSize: 13.5 }}>{intent.title}</strong>
                    </div>
                    <span className={`pill pill-${intent.status === "done" ? "completed" : intent.status}`}>
                      {intent.status}
                    </span>
                  </div>
                  {Object.keys(intent.result || {}).length > 0 && (
                    <div className="code-box" style={{ padding: "8px 10px", fontSize: 11.5 }}>
                      {JSON.stringify(intent.result)}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        ) : (
          <pre className="code-box" style={{ maxHeight: 380, minHeight: 220 }}>
            {events.length === 0
              ? "No stream events captured for this session yet."
              : events
                  .map((e) => `[${e.timestamp}] ${e.type} ${JSON.stringify(e)}`)
                  .join("\n")}
          </pre>
        )}
      </section>
    </div>
  );
};
