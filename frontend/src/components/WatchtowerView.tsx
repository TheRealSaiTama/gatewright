import React, { useMemo, useState } from "react";
import { Compass, Download, FileCode2, FileText, Shield } from "lucide-react";
import type { GraphResponse } from "../types";

interface Props {
  graph: GraphResponse | null;
}

export const WatchtowerView: React.FC<Props> = ({ graph }) => {
  const [filter, setFilter] = useState("");
  const taskId = graph?.task.id;

  const activities = useMemo(() => {
    const items = graph?.activity || [];
    const q = filter.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (a) =>
        a.actor.toLowerCase().includes(q) ||
        a.action.toLowerCase().includes(q) ||
        JSON.stringify(a.detail).toLowerCase().includes(q)
    );
  }, [graph, filter]);

  return (
    <div className="bento-grid">
      {/* Export Toolbar & Threat Model */}
      <section className="glass-panel col-5" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <span className="section-label">
            <Shield size={14} /> Plain-English Threat Map &amp; Downloads
          </span>
          {taskId && (
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <a
                className="neu-btn"
                style={{ textDecoration: "none", padding: "6px 11px", fontSize: 12 }}
                href={`/tasks/${encodeURIComponent(taskId)}/export/report`}
                target="_blank"
                rel="noreferrer"
              >
                <FileText size={13} />
                <span>HTML Report</span>
              </a>
              <a
                className="neu-btn"
                style={{ textDecoration: "none", padding: "6px 11px", fontSize: 12 }}
                href={`/tasks/${encodeURIComponent(taskId)}/export/sarif`}
                download="gatewright.sarif"
              >
                <FileCode2 size={13} />
                <span>SARIF 2.1.0</span>
              </a>
              <a
                className="neu-btn"
                style={{ textDecoration: "none", padding: "6px 11px", fontSize: 12 }}
                href={`/tasks/${encodeURIComponent(taskId)}/export/findings`}
                download="findings.json"
              >
                <Download size={13} />
                <span>JSON</span>
              </a>
            </div>
          )}
        </div>

        <pre className="code-box" style={{ maxHeight: 480, minHeight: 260 }}>
          {graph?.task.threat_model_md || "No threat model generated for this task yet."}
        </pre>
      </section>

      {/* ToolProxy Redacted Activity Ledger */}
      <section className="glass-panel col-7" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <span className="section-label">
            <Compass size={14} /> Guard’s Clipboard (Every Command Run, Secrets Masked) ({activities.length})
          </span>
          <input
            aria-label="Filter activity ledger"
            className="neu-input"
            style={{ minWidth: 220, padding: "7px 12px" }}
            placeholder="Filter actor, action, argv..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 480, overflowY: "auto" }}>
          {activities.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: 13 }}>
              No ToolProxy activity logged yet.
            </div>
          ) : (
            activities.map((a) => {
              const blocked = a.action.includes("blocked");
              return (
                <div
                  key={a.id}
                  className="glass-panel glass-panel-tight"
                  style={{ boxShadow: "none", display: "flex", flexDirection: "column", gap: 6 }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <span className={`pill ${blocked ? "pill-blocked" : "pill-completed"}`}>
                        {a.action}
                      </span>
                      <strong style={{ fontSize: 13 }}>{a.actor}</strong>
                    </div>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {a.created_at}
                    </span>
                  </div>
                  <pre className="code-box" style={{ padding: "8px 10px", fontSize: 11.5 }}>
                    {JSON.stringify(a.detail)}
                  </pre>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
};
