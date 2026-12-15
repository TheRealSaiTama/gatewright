import React, { useState } from "react";
import { Check, Copy, KeyRound, ShieldCheck } from "lucide-react";
import { createChallenge, verifyScope } from "../api";
import type { OwnershipChallenge, ScopeArtifact } from "../types";

interface Props {
  onAttachScope: (targetUrl: string, scope: ScopeArtifact) => void;
}

export const GatehouseView: React.FC<Props> = ({ onAttachScope }) => {
  const [url, setUrl] = useState("https://example.com");
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(null);
  const [method, setMethod] = useState<"well_known" | "dns_txt" | "meta_tag">("well_known");
  const [token, setToken] = useState("");
  const [rateRps, setRateRps] = useState(2.0);
  const [excluded, setExcluded] = useState("/logout, /billing");
  const [deepOptIn, setDeepOptIn] = useState(false);
  const [scope, setScope] = useState<ScopeArtifact | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  async function handleChallenge() {
    setBusy(true);
    setError(null);
    try {
      const ch = await createChallenge(url);
      setChallenge(ch);
      setToken(ch.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    setBusy(true);
    setError(null);
    try {
      const excludedList = excluded
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const artifact = await verifyScope({
        target: url,
        method,
        token,
        excluded_paths: excludedList,
        rate_limit_rps: rateRps,
        deep_opt_in: deepOptIn,
      });
      setScope(artifact);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function copy(key: string, text: string) {
    navigator.clipboard?.writeText(text);
    setCopied(key);
    setTimeout(() => setCopied(null), 1400);
  }

  return (
    <div className="bento-grid">
      <section className="glass-panel col-6" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <KeyRound size={14} /> Step 1 · Prove You Actually Own This Website
          </span>
          <span className="pill pill-info">Gate 1 · No ID, no packets</span>
        </div>

        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          No, you can’t point this at your competitor’s app. Generate a one-time pass below and drop it into your DNS, a well-known file, or a homepage tag so we know you hold the keys.
        </p>

        <div style={{ display: "flex", gap: 10 }}>
          <input
            className="neu-input"
            style={{ flex: 1 }}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://your-domain.example.com"
          />
          <button
            type="button"
            className="neu-btn primary"
            disabled={busy || !url.trim()}
            onClick={handleChallenge}
          >
            Generate Token
          </button>
        </div>

        {challenge && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {[
              {
                key: "dns",
                label: "DNS TXT Record",
                value: `${challenge.dns_record_name} TXT "${challenge.token}"`,
              },
              {
                key: "wk",
                label: "Well-Known File",
                value: `${url.replace(/\/$/, "")}${challenge.well_known_path} -> ${challenge.token}`,
              },
              {
                key: "meta",
                label: "Homepage Meta Tag",
                value: `<meta name="${challenge.meta_tag_name}" content="${challenge.token}">`,
              },
            ].map((item) => (
              <div key={item.key} className="glass-panel glass-panel-tight" style={{ boxShadow: "none" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                  <span className="section-label">{item.label}</span>
                  <button
                    type="button"
                    className="neu-btn"
                    style={{ padding: "3px 8px", fontSize: 11 }}
                    onClick={() => copy(item.key, item.value)}
                  >
                    {copied === item.key ? <Check size={12} /> : <Copy size={12} />}
                    <span>{copied === item.key ? "Copied" : "Copy"}</span>
                  </button>
                </div>
                <pre className="code-box">{item.value}</pre>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="glass-panel col-6" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="section-label">
            <ShieldCheck size={14} /> Step 2 · Check ID &amp; Print Signed Pass
          </span>
          <span className="pill pill-confirmed">Tamper-Proof Pass</span>
        </div>

        <div className="neu-track" style={{ alignSelf: "flex-start" }}>
          {(
            [
              ["well_known", ".well-known"],
              ["dns_txt", "DNS TXT"],
              ["meta_tag", "Meta Tag"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`neu-tab ${method === id ? "active" : ""}`}
              onClick={() => setMethod(id)}
            >
              {label}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <label style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
            Verification Token
            <input
              className="neu-input"
              style={{ width: "100%", marginTop: 4 }}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="gw-verify-..."
            />
          </label>

          <label style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
            Excluded Path Prefixes (comma separated)
            <input
              className="neu-input"
              style={{ width: "100%", marginTop: 4 }}
              value={excluded}
              onChange={(e) => setExcluded(e.target.value)}
            />
          </label>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
            <label style={{ fontSize: 12.5, color: "var(--text-secondary)", flex: 1 }}>
              Rate Cap: <strong>{rateRps.toFixed(1)} req/s</strong>
              <input
                type="range"
                min="0.5"
                max="10"
                step="0.5"
                value={rateRps}
                onChange={(e) => setRateRps(parseFloat(e.target.value))}
                style={{ width: "100%", marginTop: 6, accentColor: "var(--terracotta)" }}
              />
            </label>

            <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={deepOptIn}
                onChange={(e) => setDeepOptIn(e.target.checked)}
                style={{ accentColor: "var(--terracotta)" }}
              />
              <span>Deep opt-in</span>
            </label>
          </div>
        </div>

        <button
          type="button"
          className="neu-btn primary"
          disabled={busy || !token.trim()}
          onClick={handleVerify}
        >
          Verify Ownership &amp; Sign scope.json
        </button>

        {error && (
          <div style={{ color: "var(--crimson)", fontSize: 13, fontWeight: 600 }}>
            {error}
          </div>
        )}

        {scope && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="pill pill-confirmed">Signed Scope Ready</span>
              <button
                type="button"
                className="neu-btn"
                onClick={() => onAttachScope(url, scope)}
              >
                Attach to Veranda Launch Bar
              </button>
            </div>
            <pre className="code-box" style={{ maxHeight: 220 }}>
              {JSON.stringify(scope, null, 2)}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
};
