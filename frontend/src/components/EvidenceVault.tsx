import React, { useEffect, useMemo, useState } from "react";
import { Check, Copy, ExternalLink, Search, ShieldAlert, ShieldCheck, X } from "lucide-react";
import type { EvidenceRecord, FindingRecord, FindingsResponse, Severity } from "../types";

interface Props {
  findings: FindingsResponse | null;
  initialSeverity?: Severity | "all";
}

const SEVERITIES: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low", "info"];

export const EvidenceVault: React.FC<Props> = ({ findings, initialSeverity = "all" }) => {
  const [bucket, setBucket] = useState<"confirmed" | "appendix" | "all">("confirmed");
  const [severity, setSeverity] = useState<Severity | "all">(initialSeverity);
  const [toolFilter, setToolFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(40);
  const [selected, setSelected] = useState<FindingRecord | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    setSeverity(initialSeverity);
  }, [initialSeverity]);

  useEffect(() => {
    if (!selected) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selected]);

  const allTools = useMemo(() => {
    const items = [...(findings?.confirmed || []), ...(findings?.appendix || [])];
    return Array.from(new Set(items.map((f) => f.tool))).sort();
  }, [findings]);

  const filtered = useMemo(() => {
    const base =
      bucket === "confirmed"
        ? findings?.confirmed || []
        : bucket === "appendix"
        ? findings?.appendix || []
        : [...(findings?.confirmed || []), ...(findings?.appendix || [])];

    const q = query.trim().toLowerCase();
    return base.filter((f) => {
      if (severity !== "all" && f.severity !== severity) return false;
      if (toolFilter !== "all" && f.tool !== toolFilter) return false;
      if (q) {
        const hay = `${f.title} ${f.rule_id} ${f.file || ""} ${f.message} ${f.cwe.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, bucket, severity, toolFilter, query]);

  const selectedEvidence: EvidenceRecord[] = selected
    ? findings?.evidence_by_finding?.[selected.id] || []
    : [];

  function copyText(id: string, value: string) {
    navigator.clipboard?.writeText(value);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <section className="glass-panel" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
          <div className="neu-track">
            <button
              type="button"
              className={`neu-tab ${bucket === "confirmed" ? "active" : ""}`}
              onClick={() => {
                setBucket("confirmed");
                setLimit(40);
              }}
            >
              <ShieldCheck size={14} />
              Actually Broken ({findings?.confirmed_total ?? 0})
            </button>
            <button
              type="button"
              className={`neu-tab ${bucket === "appendix" ? "active" : ""}`}
              onClick={() => {
                setBucket("appendix");
                setLimit(40);
              }}
            >
              <ShieldAlert size={14} />
              Probably Fluff / Test Code ({findings?.appendix_total ?? 0})
            </button>
            <button
              type="button"
              className={`neu-tab ${bucket === "all" ? "active" : ""}`}
              onClick={() => {
                setBucket("all");
                setLimit(40);
              }}
            >
              All ({(findings?.confirmed_total ?? 0) + (findings?.appendix_total ?? 0)})
            </button>
          </div>

          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <div style={{ position: "relative" }}>
              <Search
                size={14}
                style={{
                  position: "absolute",
                  left: 12,
                  top: "50%",
                  transform: "translateY(-50%)",
                  color: "var(--text-muted)",
                }}
              />
              <input
                aria-label="Filter findings"
                className="neu-input"
                style={{ paddingLeft: 34, minWidth: 220 }}
                placeholder="Search rule, file, CWE..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>

            <select
              aria-label="Filter by tool"
              className="neu-select"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
            >
              <option value="all">All tools</option>
              {allTools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              className={`neu-tab ${severity === sev ? "active" : ""}`}
              style={{ padding: "5px 12px", fontSize: 12 }}
              onClick={() => setSeverity(sev)}
            >
              {sev}
            </button>
          ))}
        </div>
      </section>

      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {filtered.length === 0 ? (
          <div className="glass-panel" style={{ color: "var(--text-muted)" }}>
            No findings match the active Evidence Vault filters.
          </div>
        ) : (
          filtered.slice(0, limit).map((f) => (
            <article
              key={f.id}
              className="glass-item interactive"
              style={{ cursor: "pointer" }}
              onClick={() => setSelected(f)}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 6, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className={`pill pill-${f.severity}`}>{f.severity}</span>
                    <span className={`pill pill-${f.status}`}>{f.status}</span>
                    <span className="pill pill-info">{f.tool}</span>
                    <span className="pill pill-info">reach: {f.reachability}</span>
                    <strong style={{ fontSize: 14.5 }}>{f.title}</strong>
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {f.rule_id} · {f.file || "(no file)"}
                    {f.line ? `:${f.line}` : ""}
                  </div>
                </div>
                <span className="neu-btn" style={{ padding: "6px 11px", fontSize: 12 }}>
                  Show Receipt
                </span>
              </div>

              <p style={{ margin: "10px 0 0", fontSize: 13.5, color: "var(--text-secondary)" }}>
                {f.message}
              </p>
              {f.triage_note && (
                <div style={{ marginTop: 8, fontSize: 12.5, color: "var(--text-muted)" }}>
                  Triage: {f.triage_note}
                </div>
              )}
            </article>
          ))
        )}

        {filtered.length > limit && (
          <button
            type="button"
            className="neu-btn"
            style={{ alignSelf: "center" }}
            onClick={() => setLimit((l) => l + 50)}
          >
            Load 50 more ({filtered.length - limit} remaining)
          </button>
        )}
      </div>

      {/* Frosted Evidence & Replay Drawer */}
      {selected && (
        <div className="drawer-backdrop" onClick={() => setSelected(null)}>
          <div className="drawer-sheet" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <span className={`pill pill-${selected.severity}`}>{selected.severity}</span>
                <span className={`pill pill-${selected.status}`}>{selected.status}</span>
              </div>
              <button type="button" className="neu-btn" onClick={() => setSelected(null)}>
                <X size={15} />
                <span>Close</span>
              </button>
            </div>

            <h2 className="display-title" style={{ fontSize: "1.3rem" }}>
              {selected.title}
            </h2>
            <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
              {selected.tool} · {selected.rule_id} · {selected.file || "(no file)"}
              {selected.line ? `:${selected.line}` : ""}
            </div>

            <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
              {selected.message}
            </p>

            {selected.secret_fingerprint && (
              <div className="pill pill-high" style={{ alignSelf: "flex-start" }}>
                Secret Fingerprint: {selected.secret_fingerprint} (value redacted)
              </div>
            )}

            {selected.snippet && (
              <div>
                <div className="section-label" style={{ marginBottom: 6 }}>
                  Captured Code / Snippet
                </div>
                <pre className="code-box">{selected.snippet}</pre>
              </div>
            )}

            {selected.fix_patch && (
              <div>
                <div className="section-label" style={{ marginBottom: 6 }}>
                  Suggested Fix Diff
                </div>
                <pre className="code-box">{selected.fix_patch}</pre>
              </div>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="section-label">
                Skeptic Agent Replay Receipts ({selectedEvidence.length})
              </div>
              {selectedEvidence.length === 0 ? (
                <div className="glass-panel glass-panel-tight" style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                  Nobody could prove this one works, so it sits quietly in the fluff drawer.
                </div>
              ) : (
                selectedEvidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="glass-panel glass-panel-tight"
                    style={{ display: "flex", flexDirection: "column", gap: 8, boxShadow: "none" }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong style={{ fontSize: 13 }}>{ev.kind}</strong>
                      <span
                        className={`pill pill-${
                          ev.validator_verdict === "confirmed" ? "confirmed" : "unconfirmed"
                        }`}
                      >
                        verdict: {ev.validator_verdict}
                      </span>
                    </div>

                    {ev.validator_notes && (
                      <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                        {ev.validator_notes}
                      </div>
                    )}

                    {ev.replay_command && (
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <span className="section-label">Replay Command</span>
                          <button
                            type="button"
                            className="neu-btn"
                            style={{ padding: "3px 8px", fontSize: 11 }}
                            onClick={() => copyText(ev.id, ev.replay_command!)}
                          >
                            {copiedId === ev.id ? <Check size={12} /> : <Copy size={12} />}
                            <span>{copiedId === ev.id ? "Copied" : "Copy"}</span>
                          </button>
                        </div>
                        <pre className="code-box">{ev.replay_command}</pre>
                      </div>
                    )}

                    {(ev.expected || ev.actual) && (
                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, fontSize: 12 }}>
                        <div className="code-box">
                          <strong>Expected:</strong> {ev.expected}
                        </div>
                        <div className="code-box">
                          <strong>Actual:</strong> {ev.actual}
                        </div>
                      </div>
                    )}

                    {ev.http_request && (
                      <div>
                        <div className="section-label" style={{ marginBottom: 4 }}>HTTP Request</div>
                        <pre className="code-box">{ev.http_request}</pre>
                      </div>
                    )}
                    {ev.http_response && (
                      <div>
                        <div className="section-label" style={{ marginBottom: 4 }}>HTTP Response</div>
                        <pre className="code-box">{ev.http_response}</pre>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            {selected.references.filter((u) => /^https?:\/\//i.test(u)).length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="section-label">References</span>
                {selected.references
                  .filter((u) => /^https?:\/\//i.test(u))
                  .map((url) => (
                  <a
                    key={url}
                    href={url}
                    target="_blank"
                    rel="noreferrer noopener"
                    style={{
                      color: "var(--terracotta)",
                      fontSize: 12.5,
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      wordBreak: "break-all",
                    }}
                  >
                    <ExternalLink size={12} />
                    <span>{url}</span>
                  </a>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
