import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  Check,
  Compass,
  Copy,
  Home,
  KeyRound,
  Laptop,
  Minus,
  Network,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { DualGraphExplorer } from "./DualGraphExplorer";
import { EvidenceVault } from "./EvidenceVault";
import { GatehouseView } from "./GatehouseView";
import { SunroomView } from "./SunroomView";
import { WatchtowerView } from "./WatchtowerView";
import type {
  FindingsResponse,
  GraphResponse,
  RoomId,
  ScopeArtifact,
  Severity,
  StreamEvent,
  TaskSummary,
} from "../types";

interface Props {
  tasks: TaskSummary[];
  selectedTaskId: string;
  onSelectTask: (id: string) => void;
  onRefresh: () => void;
  graph: GraphResponse | null;
  findings: FindingsResponse | null;
  events: StreamEvent[];
  sseConnected: boolean;
  mode: "repo" | "url";
  onChangeMode: (m: "repo" | "url") => void;
  target: string;
  onChangeTarget: (t: string) => void;
  selectedScanners: string[];
  onToggleScanner: (name: string) => void;
  attachedScope: ScopeArtifact | null;
  onAttachScope: (targetUrl: string, scope: ScopeArtifact) => void;
  onLaunch: () => void;
  launching: boolean;
  launchError: string | null;
  activeRoom: RoomId;
  onSelectRoom: (room: RoomId) => void;
  vaultSeverity: Severity | "all";
  onInspectVault: (severity?: Severity) => void;
  onOpenPorch: () => void;
}

interface DocTopic {
  id: string;
  title: string;
  badge: string;
  summary: string;
  command: string;
  details: string[];
}

interface ReleaseNote {
  id: string;
  meta: string;
  title: string;
  excerpt: string;
  image: string;
  url: string;
  tag: string;
  body: string[];
}

const REPO_URL = "https://github.com/TheRealSaiTama/gatewright";
const INSTALL_CMD = "pip install gatewright";
const ALL_SCANNERS = ["gitleaks", "semgrep", "trivy", "osv-scanner"];

const DOC_TOPICS: DocTopic[] = [
  {
    id: "ownership",
    title: "Gate 1 · Ownership Verification",
    badge: "GATE 1",
    summary:
      "Target scans never launch until Gatewright verifies administrative ownership via DNS TXT challenge, HTTP well-known token, or signed local git origin.",
    command: "gatewright scope verify --target ./repo --proof-token .gatewright-proof",
    details: [
      "Rejects unauthorized remote URLs before outbound requests leave the worker.",
      "Logs cryptographically hashed scope artifacts into SQLite prior to planner execution.",
      "Prevents accidental third-party probing inside shared CI runners.",
    ],
  },
  {
    id: "blueprint",
    title: "Blueprint · Reachable AST Slicing",
    badge: "AST GRAPH",
    summary:
      "Raw grep scanners treat commented examples and dead fixtures identically to production request handlers. Gatewright traces call graphs before escalating.",
    command: "gatewright scan --repo . --slice-reachable --db gatewright-out/gatewright.db",
    details: [
      "Connects entrypoints, middleware sanitizers, and sink calls in one directed graph.",
      "Links Gitleaks, Semgrep Core, Trivy FS, and OSV-Scanner findings by file and symbol.",
      "Filters unreachable alerts into the appendix automatically with full provenance.",
    ],
  },
  {
    id: "replay",
    title: "Gate 2 · Skeptic Evidence Replay",
    badge: "GATE 2",
    summary:
      "Every headline finding must survive deterministic reproduction inside an isolated Skeptic Replay pass before crossing the confirmation gate.",
    command: "gatewright replay --task <task_id> --strict-evidence",
    details: [
      "Executes structured PoC checks and stores sanitized request/output transcripts.",
      "Demotes non-reproducible scanner noise to the appendix without losing auditability.",
      "Exports reproducible SARIF and JSONL bundles suitable for security engineering triage.",
    ],
  },
  {
    id: "cli",
    title: "CLI & Embedded Obsidian Workbench",
    badge: "CLI / UI",
    summary:
      "Run audits offline from your terminal and inspect every verified proof, graph edge, and appendix triage row directly inside the /landing workbench.",
    command: "gatewright serve --db gatewright-out/gatewright.db --host 127.0.0.1 --port 8080",
    details: [
      "Zero external telemetry or SaaS account required; all persistence stays in local SQLite.",
      "Streams live worker progress via Server-Sent Events (SSE) while replay jobs run.",
      "Keeps launch controls, AST graphs, and proof replay unified inside one /landing workspace.",
    ],
  },
];

const RELEASE_NOTES: ReleaseNote[] = [
  {
    id: "v01-replay",
    meta: "Dec 2026 · 4 min",
    title: "v0.1: Gate 2 replay and unified workbench",
    excerpt:
      "Skeptic Replay now verifies SQLite persistence, filters test-only matches to the appendix, and streams agent state right inside /landing.",
    image: "/screenshots/sunroom.png",
    url: "gatewright://localhost/sunroom",
    tag: "OVERVIEW METRICS",
    body: [
      "Unverified scanner output routinely spikes into hundreds of alerts per commit. In Gatewright v0.1, every candidate must pass both code ownership verification and Skeptic Replay before surfacing in Confirmed Findings.",
      "Across our live benchmark repository scan, 557 raw matches compressed cleanly to 80 reproducible findings, while 477 non-exploitable or test-fixture alerts remained inspectable in the appendix.",
      "All audit views—Overview, AST Graph, Findings, Ownership Gate, and Reports—now run directly inside the Obsidian workbench on /landing.",
    ],
  },
  {
    id: "appendix-split",
    meta: "Dec 2026 · 5 min",
    title: "Why 477 alerts belong in the appendix",
    excerpt:
      "Separating unverified heuristic hits from proven attack paths stops alert fatigue without deleting raw evidence.",
    image: "/screenshots/blueprint.png",
    url: "gatewright://localhost/blueprint",
    tag: "AST GRAPH",
    body: [
      "Deleting noisy alerts breaks audit compliance; elevating every grep match breaks developer trust. Gatewright solves this with a strict binary split backed by Blueprint reachability slicing.",
      "Findings inside unreachable helpers, disabled routes, or unvalidated mock fixtures are labeled with exact downgrade reasons in the appendix while verified paths take top billing.",
    ],
  },
  {
    id: "pinned-scanners",
    meta: "Dec 2026 · 6 min",
    title: "Pinning Gitleaks and Semgrep offline",
    excerpt:
      "Exact binary manifests keep laptop audits and CI workers byte-identical without hidden cloud rulesets.",
    image: "/screenshots/gatehouse.png",
    url: "gatewright://localhost/gatehouse",
    tag: "GATEHOUSE",
    body: [
      "Floating scanner versions turn reproducible security builds into moving targets. Gatewright binds specific local tool binaries—Gitleaks, Semgrep, Trivy, and OSV-Scanner—behind deterministic command wrappers.",
      "Every run records exact tool invocations alongside Ownership Gate proofs so teams can replay historical findings months later.",
    ],
  },
];

const COMPARE_ROWS: Array<{ label: string; ours: boolean; naked: boolean }> = [
  { label: "Ownership verification first", ours: true, naked: false },
  { label: "Reachability AST slicing", ours: true, naked: false },
  { label: "Replay-verified proof gate", ours: true, naked: false },
  { label: "Pinned offline scanners", ours: true, naked: true },
  { label: "Confirmed vs appendix split", ours: true, naked: false },
  { label: "SQLite audit trail", ours: true, naked: false },
];

const GatewrightMark: React.FC<{ size?: number }> = ({ size = 24 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <rect width="24" height="24" fill="#faf8f9" />
    <path
      d="M5 7.5H19V10H16.5V19H14V12.5C14 11.4 13.1 10.5 12 10.5C10.9 10.5 10 11.4 10 12.5V19H7.5V10H5V7.5Z"
      fill="#0a0a0c"
    />
  </svg>
);

const ToolGlyph: React.FC<{ variant: number }> = ({ variant }) => {
  switch (variant % 3) {
    case 0:
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect x="2" y="2" width="12" height="12" stroke="currentColor" strokeWidth="1.6" />
          <rect x="6" y="6" width="4" height="4" fill="currentColor" />
        </svg>
      );
    case 1:
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.6" />
          <circle cx="8" cy="8" r="2.2" fill="currentColor" />
        </svg>
      );
    default:
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path d="M8 1.5L14.5 8L8 14.5L1.5 8L8 1.5Z" stroke="currentColor" strokeWidth="1.6" />
        </svg>
      );
  }
};

const BrowserFrame: React.FC<{
  src: string;
  alt: string;
  url: string;
  tag: string;
}> = ({ src, alt, url, tag }) => (
  <div className="gw-obs-browser-frame">
    <div className="gw-obs-browser-bar">
      <div className="gw-obs-browser-dots" aria-hidden="true">
        <span className="gw-obs-browser-dot" />
        <span className="gw-obs-browser-dot" />
        <span className="gw-obs-browser-dot" />
      </div>
      <span className="gw-obs-browser-url">{url}</span>
      <span className="gw-obs-browser-tag">{tag}</span>
    </div>
    <img className="gw-obs-browser-img" src={src} alt={alt} />
  </div>
);

export const ArchitecturalLanding: React.FC<Props> = ({
  tasks,
  selectedTaskId,
  onSelectTask,
  onRefresh,
  graph,
  findings,
  events,
  sseConnected,
  mode,
  onChangeMode,
  target,
  onChangeTarget,
  selectedScanners,
  onToggleScanner,
  attachedScope,
  onAttachScope,
  onLaunch,
  launching,
  launchError,
  activeRoom,
  onSelectRoom,
  vaultSeverity,
  onInspectVault,
  onOpenPorch,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [activeDocId, setActiveDocId] = useState<string | null>(null);
  const [activeNote, setActiveNote] = useState<ReleaseNote | null>(null);
  const [platformModal, setPlatformModal] = useState<{
    name: string;
    subtitle: string;
    command: string;
    notes: string;
    isUi?: boolean;
  } | null>(null);

  const activeTask = tasks.find((t) => t.id === selectedTaskId) || null;
  const isRunning = activeTask?.status === "running" || sseConnected;

  const confirmedCount = findings && findings.confirmed_total > 0 ? findings.confirmed_total : 80;
  const rawCount =
    findings && findings.confirmed_total > 0
      ? findings.confirmed_total + findings.appendix_total
      : 557;

  const liveConfirmed = findings?.confirmed_total ?? 0;
  const liveAppendix = findings?.appendix_total ?? 0;
  const liveNodes = graph?.nodes.length ?? 0;

  useEffect(() => {
    document.documentElement.classList.add("gw-obs-root");
    return () => {
      document.documentElement.classList.remove("gw-obs-root");
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSearchOpen(false);
        setActiveDocId(null);
        setActiveNote(null);
        setPlatformModal(null);
      } else if (
        e.key === "/" &&
        !searchOpen &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA"
      ) {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [searchOpen]);

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // ignore clipboard permissions error and still show feedback
    }
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
  };

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };

  const openRoomInWorkbench = (room: RoomId) => {
    onSelectRoom(room);
    scrollToSection("workspace");
  };

  const searchItems = useMemo(() => {
    const docs = DOC_TOPICS.map((d) => ({
      kind: "Docs",
      title: d.title,
      desc: d.summary,
      action: () => {
        setSearchOpen(false);
        setActiveDocId(d.id);
      },
    }));
    const notes = RELEASE_NOTES.map((n) => ({
      kind: "Release",
      title: n.title,
      desc: n.excerpt,
      action: () => {
        setSearchOpen(false);
        setActiveNote(n);
      },
    }));
    const rooms = [
      {
        kind: "Workbench",
        title: "Overview & Security Telemetry",
        desc: "Switch to the live summary gauges and agent execution tree inside /landing.",
        action: () => {
          setSearchOpen(false);
          openRoomInWorkbench("sunroom");
        },
      },
      {
        kind: "Workbench",
        title: "Dual Graph Explorer (AST & Assets)",
        desc: "Pan and inspect goal states, reachable sinks, and repository nodes.",
        action: () => {
          setSearchOpen(false);
          openRoomInWorkbench("blueprint");
        },
      },
      {
        kind: "Workbench",
        title: "Findings & Replay Drawer",
        desc: "Triage verified findings vs appendix alerts and inspect PoC transcripts.",
        action: () => {
          setSearchOpen(false);
          openRoomInWorkbench("vault");
        },
      },
      {
        kind: "Workbench",
        title: "Gate 1 · Ownership Verification",
        desc: "Issue challenge tokens and attach signed scope artifacts before URL scanning.",
        action: () => {
          setSearchOpen(false);
          openRoomInWorkbench("gatehouse");
        },
      },
    ];
    const all = [...rooms, ...docs, ...notes];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.desc.toLowerCase().includes(q) ||
        item.kind.toLowerCase().includes(q)
    );
  }, [searchQuery]);

  const currentDoc = DOC_TOPICS.find((d) => d.id === activeDocId) ?? DOC_TOPICS[0];

  const rooms: Array<{ id: RoomId; label: string; icon: React.ReactNode; badge?: string }> = [
    { id: "sunroom", label: "Overview", icon: <Home size={14} /> },
    {
      id: "blueprint",
      label: "AST Graph",
      icon: <Network size={14} />,
      badge: liveNodes ? `${liveNodes}` : undefined,
    },
    {
      id: "vault",
      label: "Findings",
      icon: <ShieldCheck size={14} />,
      badge: `${liveConfirmed} / ${liveConfirmed + liveAppendix}`,
    },
    { id: "gatehouse", label: "Ownership Gate", icon: <KeyRound size={14} /> },
    { id: "watchtower", label: "Reports & Logs", icon: <Compass size={14} /> },
  ];

  return (
    <div className="gw-obs" id="top">
      {/* 1. Site Header: Brand row above full-width 4-link nav */}
      <header className="gw-obs-header">
        <div className="gw-obs-header-top-wrap">
          <div className="gw-obs-container gw-obs-header-top">
            <div className="gw-obs-header-left">
              <button
                type="button"
                className="gw-obs-text-btn"
                onClick={() => setSearchOpen(true)}
                aria-label="Search documentation and capabilities"
              >
                <Search size={15} strokeWidth={1.75} aria-hidden="true" />
                <span className="gw-obs-hide-xs">Search</span>
              </button>
            </div>

            <button
              type="button"
              className="gw-obs-brand"
              onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}
            >
              <GatewrightMark size={24} />
              <span>Gatewright</span>
            </button>

            <div className="gw-obs-header-right">
              <button
                type="button"
                className="gw-obs-text-btn"
                onClick={() => scrollToSection("workspace")}
              >
                Workspace
              </button>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => scrollToSection("install")}
              >
                Install
              </button>
            </div>
          </div>
        </div>

        <nav className="gw-obs-nav-wrap" aria-label="Primary navigation">
          <div className="gw-obs-container gw-obs-nav">
            <button
              type="button"
              className="gw-obs-nav-link"
              onClick={() => scrollToSection("workspace")}
            >
              Workspace
            </button>
            <button
              type="button"
              className="gw-obs-nav-link"
              onClick={() => setActiveDocId("ownership")}
            >
              Docs
            </button>
            <button
              type="button"
              className="gw-obs-nav-link"
              onClick={() => scrollToSection("comparison")}
            >
              Comparison
            </button>
            <button
              type="button"
              className="gw-obs-nav-link"
              onClick={() => scrollToSection("changelog")}
            >
              Changelog
            </button>
          </div>
        </nav>
      </header>

      <main>
        {/* 2. Hero Section */}
        <section className="gw-obs-hero">
          <div className="gw-obs-hero-glow" aria-hidden="true" />
          <div className="gw-obs-container gw-obs-hero-inner">
            <div className="gw-obs-hero-copy">
              <h1 className="gw-obs-h1">
                Audit with proof,
                <br />
                not scanner noise
              </h1>
              <p className="gw-obs-hero-lead">
                Gatewright proves ownership first, traces reachable paths, and gates every
                finding behind replay.
              </p>

              <div className="gw-obs-hero-actions">
                <button
                  type="button"
                  className="gw-obs-btn-primary"
                  onClick={() => scrollToSection("workspace")}
                >
                  Open Workbench
                </button>
                <button
                  type="button"
                  className="gw-obs-btn-secondary"
                  onClick={() => setActiveDocId("ownership")}
                >
                  Read the docs
                </button>
              </div>

              <div className="gw-obs-hero-cmd-wrap">
                <div className="gw-obs-cmd-box">
                  <code className="gw-obs-cmd-code">$ {INSTALL_CMD}</code>
                  <button
                    type="button"
                    className="gw-obs-btn-compact"
                    onClick={() => handleCopy("hero", INSTALL_CMD)}
                  >
                    {copiedId === "hero" ? (
                      <>
                        <Check size={14} aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy size={14} aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>

            <div className="gw-obs-metrics" aria-label="Verification benchmarks">
              <div>
                <div className="gw-obs-metric-val">
                  {confirmedCount} / {rawCount}
                </div>
                <div className="gw-obs-metric-label">confirmed vs raw alerts</div>
              </div>
              <div>
                <div className="gw-obs-metric-val">4</div>
                <div className="gw-obs-metric-label">pinned scanners</div>
              </div>
              <div>
                <div className="gw-obs-metric-val">2</div>
                <div className="gw-obs-metric-label">code-enforced gates</div>
              </div>
              <div>
                <div className="gw-obs-metric-val">0</div>
                <div className="gw-obs-metric-label">unverified headlines</div>
              </div>
            </div>
          </div>
        </section>

        {/* Embedded Live Main Application (#workspace) — Same Obsidian Theme */}
        <section id="workspace" className="gw-obs-band">
          <div className="gw-obs-container">
            <div className="gw-obs-workbench-head">
              <div>
                <h2 className="gw-obs-h2">Audit workbench</h2>
                <p className="gw-obs-subcopy">
                  Run repository or owned-URL audits, inspect reachable AST graphs, and verify
                  reproducible PoC transcripts right here inside one unified console.
                </p>
              </div>

              <div className="gw-obs-workbench-controls">
                <span className="gw-obs-status-badge">
                  <span className={`gw-obs-status-square ${isRunning ? "running" : ""}`} />
                  <span>
                    {isRunning ? "Agents Running" : activeTask ? activeTask.status : "Ready"}
                  </span>
                </span>

                <select
                  aria-label="Select recorded audit task"
                  className="gw-obs-search-input gw-obs-task-select"
                  value={selectedTaskId}
                  onChange={(e) => onSelectTask(e.target.value)}
                >
                  {tasks.length === 0 ? (
                    <option value="">No audit tasks recorded yet</option>
                  ) : (
                    tasks.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.mode.toUpperCase()} · {t.target.replace(/^https?:\/\//, "").slice(0, 34)} (
                        {t.status})
                      </option>
                    ))
                  )}
                </select>

                <button
                  type="button"
                  className="gw-obs-btn-compact"
                  onClick={onRefresh}
                  title="Sync tasks and findings from SQLite"
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  <span>Sync</span>
                </button>
              </div>
            </div>

            <div className="gw-obs-app">
              {/* Launcher Panel */}
              <div className="gw-obs-launcher">
                <div className="gw-obs-launcher-row">
                  <div className="neu-track" role="group" aria-label="Audit mode">
                    <button
                      type="button"
                      className={`neu-tab ${mode === "repo" ? "active" : ""}`}
                      onClick={() => onChangeMode("repo")}
                    >
                      Git Repo
                    </button>
                    <button
                      type="button"
                      className={`neu-tab ${mode === "url" ? "active" : ""}`}
                      onClick={() => onChangeMode("url")}
                    >
                      Owned URL
                    </button>
                  </div>

                  <input
                    aria-label="Audit target repository or URL"
                    className="neu-input"
                    style={{ flex: 1, minWidth: 240 }}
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
                    <Play size={14} aria-hidden="true" />
                    <span>{launching ? "Starting..." : "Run Audit"}</span>
                  </button>
                </div>

                <div className="gw-obs-room-bar">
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
                            style={{ padding: "6px 12px", fontSize: 12, border: "1px solid #222325" }}
                            onClick={() => onToggleScanner(name)}
                          >
                            {name}
                          </button>
                        );
                      })}
                    </div>
                  ) : (
                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                      {attachedScope ? (
                        <span className="pill pill-confirmed">
                          Signed Scope Ready · {attachedScope.allowed_hosts.join(", ")} (
                          {attachedScope.rate_limit_rps} rps)
                        </span>
                      ) : (
                        <span className="pill pill-blocked">
                          <ShieldAlert size={12} aria-hidden="true" />
                          No signed scope attached — Ownership Gate enforces proof first
                        </span>
                      )}
                      <button
                        type="button"
                        className="neu-btn"
                        style={{ padding: "6px 12px", fontSize: 12 }}
                        onClick={() => onSelectRoom("gatehouse")}
                      >
                        Configure Ownership Gate
                      </button>
                    </div>
                  )}

                  {launchError && (
                    <span style={{ color: "var(--crimson)", fontSize: 13, fontWeight: 500 }}>
                      {launchError}
                    </span>
                  )}
                </div>
              </div>

              {/* Unified Room Navigation Track */}
              <div className="gw-obs-room-bar">
                <div className="neu-track" role="tablist" aria-label="Audit workbench modules" style={{ overflowX: "auto", maxWidth: "100%" }}>
                  {rooms.map((r) => {
                    const active = activeRoom === r.id;
                    return (
                      <button
                        key={r.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className={`neu-tab ${active ? "active" : ""}`}
                        onClick={() => onSelectRoom(r.id)}
                      >
                        {r.icon}
                        <span>{r.label}</span>
                        {r.badge && (
                          <span
                            style={{
                              fontSize: 11,
                              padding: "1px 6px",
                              background: active ? "#040404" : "#16161a",
                              color: active ? "#efedef" : "#d6d6d5",
                              border: "1px solid #222325",
                            }}
                          >
                            {r.badge}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Live Active Module Surface */}
              {activeRoom === "sunroom" && (
                <SunroomView
                  graph={graph}
                  findings={findings}
                  events={events}
                  onInspectVault={onInspectVault}
                  onOpenBlueprint={() => onSelectRoom("blueprint")}
                />
              )}

              {activeRoom === "blueprint" && <DualGraphExplorer graph={graph} />}

              {activeRoom === "vault" && (
                <EvidenceVault findings={findings} initialSeverity={vaultSeverity} />
              )}

              {activeRoom === "gatehouse" && (
                <GatehouseView
                  onAttachScope={(verifiedUrl, scope) => {
                    onAttachScope(verifiedUrl, scope);
                  }}
                />
              )}

              {activeRoom === "watchtower" && <WatchtowerView graph={graph} />}
            </div>
          </div>
        </section>

        {/* 3. Comparison Section */}
        <section id="comparison" className="gw-obs-band">
          <div className="gw-obs-container">
            <h2 className="gw-obs-h2">Gatewright against naked scanners</h2>
            <p className="gw-obs-subcopy">
              Static and dependency scanners dump every pattern match into one queue. Gatewright
              isolates unverified hits in the appendix until replay proves impact.
            </p>

            <div className="gw-obs-compare-grid">
              <div className="gw-obs-compare-card ours">
                <div className="gw-obs-compare-head">
                  <h3 className="gw-obs-compare-title">Gatewright</h3>
                  <span className="gw-obs-badge-ours">Ours</span>
                </div>
                <ul className="gw-obs-compare-list">
                  {COMPARE_ROWS.map((row) => (
                    <li key={row.label} className="gw-obs-compare-row">
                      <span className="gw-obs-compare-mark" aria-hidden="true">
                        <Check size={15} strokeWidth={2} />
                      </span>
                      <span>{row.label}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="gw-obs-compare-card">
                <div className="gw-obs-compare-head">
                  <h3 className="gw-obs-compare-title">Naked Scanners</h3>
                </div>
                <ul className="gw-obs-compare-list">
                  {COMPARE_ROWS.map((row) => (
                    <li
                      key={row.label}
                      className={`gw-obs-compare-row ${row.naked ? "" : "muted"}`}
                    >
                      <span className="gw-obs-compare-mark" aria-hidden="true">
                        {row.naked ? (
                          <Check size={15} strokeWidth={2} />
                        ) : (
                          <Minus size={15} strokeWidth={2} />
                        )}
                      </span>
                      <span>{row.label}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <p className="gw-obs-compare-note">
              Compared with default uncalibrated Gitleaks, Semgrep, Trivy, and OSV-Scanner output.
            </p>
          </div>
        </section>

        {/* 4. Logo Cloud Section */}
        <section id="architecture" className="gw-obs-band">
          <div className="gw-obs-container gw-obs-logos-layout">
            <div>
              <h2 className="gw-obs-logos-title">Engines verified behind the gates</h2>
              <p className="gw-obs-logos-caption">
                Pinned binary hashes, local advisories, and AST sinks running inside one
                deterministic worker pipeline.
              </p>
            </div>

            <div className="gw-obs-logo-grid" role="list" aria-label="Integrated security engines">
              {[
                "Gitleaks v8.24",
                "Semgrep Core",
                "Trivy FS",
                "OSV-Scanner",
                "AST Slicer",
                "Skeptic Replay",
              ].map((engine, index) => (
                <div key={engine} className="gw-obs-logo-cell" role="listitem">
                  <ToolGlyph variant={index} />
                  <span>{engine}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 5. Features Section: Alternating screenshots linking straight into live Workbench tabs */}
        <section id="features" className="gw-obs-band">
          <div className="gw-obs-container">
            <div className="gw-obs-center-head">
              <h2 className="gw-obs-h2">Everything in two gates</h2>
              <p className="gw-obs-subcopy">
                From scope proof at the door to deterministic PoC replay, every stage leaves
                inspectable state in SQLite.
              </p>
            </div>

            <div className="gw-obs-feature-stack">
              <div className="gw-obs-feature-row">
                <div className="gw-obs-feature-media">
                  <BrowserFrame
                    src="/screenshots/gatehouse.png"
                    alt="Gatewright Ownership Gate verification controls"
                    url="gatewright://localhost/gatehouse"
                    tag="GATE 1 · SCOPE"
                  />
                </div>
                <div className="gw-obs-feature-copy">
                  <h3 className="gw-obs-h3">Ownership gate at the door</h3>
                  <p className="gw-obs-feature-text">
                    Before a single packet or scan starts, Gatewright enforces DNS TXT, well-known
                    token, or git-remote signer proofs so you never audit targets you do not control.
                  </p>
                  <button
                    type="button"
                    className="gw-obs-inline-link"
                    onClick={() => openRoomInWorkbench("gatehouse")}
                  >
                    <span>Open Ownership Gate</span>
                    <ArrowRight size={15} aria-hidden="true" />
                  </button>
                </div>
              </div>

              <div className="gw-obs-feature-row reverse">
                <div className="gw-obs-feature-media">
                  <BrowserFrame
                    src="/screenshots/blueprint.png"
                    alt="Gatewright AST Graph rendering reachable task graph nodes and state"
                    url="gatewright://localhost/blueprint"
                    tag="AST SLICING"
                  />
                </div>
                <div className="gw-obs-feature-copy">
                  <h3 className="gw-obs-h3">Reachable slice over raw grep</h3>
                  <p className="gw-obs-feature-text">
                    Raw scanners flag dead imports and test fixtures alongside real routes.
                    Gatewright builds an AST call-graph slice connecting entrypoints, validators, and
                    live sinks first.
                  </p>
                  <button
                    type="button"
                    className="gw-obs-inline-link"
                    onClick={() => openRoomInWorkbench("blueprint")}
                  >
                    <span>Open AST Graph</span>
                    <ArrowRight size={15} aria-hidden="true" />
                  </button>
                </div>
              </div>

              <div className="gw-obs-feature-row">
                <div className="gw-obs-feature-media">
                  <BrowserFrame
                    src="/screenshots/vault.png"
                    alt="Gatewright Findings panel inspecting evidence replay transcript"
                    url="gatewright://localhost/vault"
                    tag="GATE 2 · REPLAY"
                  />
                </div>
                <div className="gw-obs-feature-copy">
                  <h3 className="gw-obs-h3">Deterministic proof replay</h3>
                  <p className="gw-obs-feature-text">
                    Skeptic Replay runs structured reproduction checks in isolation. Findings
                    without captured execution evidence drop straight to the appendix.
                  </p>
                  <button
                    type="button"
                    className="gw-obs-inline-link"
                    onClick={() => openRoomInWorkbench("vault")}
                  >
                    <span>Open Findings Vault</span>
                    <ArrowRight size={15} aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 6. Download Section */}
        <section id="install" className="gw-obs-band">
          <div className="gw-obs-container gw-obs-download-layout">
            <div>
              <h2 className="gw-obs-h2">Install Gatewright in one line</h2>
              <p className="gw-obs-subcopy">
                Works on any Python 3.11+ workstation or self-hosted CI runner. Zero cloud calls or
                telemetry.
              </p>
              <div style={{ marginTop: 28 }}>
                <div className="gw-obs-cmd-box">
                  <code className="gw-obs-cmd-code">$ {INSTALL_CMD}</code>
                  <button
                    type="button"
                    className="gw-obs-btn-compact"
                    onClick={() => handleCopy("download", INSTALL_CMD)}
                  >
                    {copiedId === "download" ? (
                      <>
                        <Check size={14} aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy size={14} aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>

            <div className="gw-obs-platform-list">
              <div className="gw-obs-platform-row">
                <div className="gw-obs-platform-icon" aria-hidden="true">
                  <Laptop size={18} strokeWidth={1.75} />
                </div>
                <div>
                  <div className="gw-obs-platform-name">Workstation CLI</div>
                  <div className="gw-obs-platform-meta">
                    macOS, Windows, Linux (Python 3.11+)
                  </div>
                </div>
                <button
                  type="button"
                  className="gw-obs-btn-compact"
                  onClick={() =>
                    setPlatformModal({
                      name: "Workstation CLI",
                      subtitle: "Local repo scanning & Skeptic Replay",
                      command: "pip install gatewright && gatewright scan --repo .",
                      notes:
                        "Installs the core CLI, Ownership Gate checker, AST slicer, and SQLite audit store on Python 3.11+.",
                    })
                  }
                >
                  Download
                </button>
              </div>

              <div className="gw-obs-platform-row">
                <div className="gw-obs-platform-icon" aria-hidden="true">
                  <Server size={18} strokeWidth={1.75} />
                </div>
                <div>
                  <div className="gw-obs-platform-name">CI Worker</div>
                  <div className="gw-obs-platform-meta">
                    Deterministic SARIF &amp; SQLite artifacts
                  </div>
                </div>
                <button
                  type="button"
                  className="gw-obs-btn-compact"
                  onClick={() =>
                    setPlatformModal({
                      name: "CI Worker",
                      subtitle: "Pinned scanners in ephemeral runners",
                      command:
                        "pip install 'gatewright[scanners,server]' && gatewright selftest",
                      notes:
                        "Verifies bundled scanner binaries and fails pipelines only on Replay-confirmed findings.",
                    })
                  }
                >
                  Download
                </button>
              </div>

              <div className="gw-obs-platform-row">
                <div className="gw-obs-platform-icon" aria-hidden="true">
                  <Terminal size={18} strokeWidth={1.75} />
                </div>
                <div>
                  <div className="gw-obs-platform-name">Embedded Web UI</div>
                  <div className="gw-obs-platform-meta">
                    Unified workbench right inside /landing
                  </div>
                </div>
                <button
                  type="button"
                  className="gw-obs-btn-compact"
                  onClick={() =>
                    setPlatformModal({
                      name: "Embedded Web UI",
                      subtitle: "Built-in local console inside /landing",
                      command:
                        "gatewright serve --db gatewright-out/gatewright.db --host 127.0.0.1 --port 8080",
                      notes:
                        "Runs locally on 127.0.0.1 and powers the interactive Audit Workbench directly on /landing.",
                      isUi: true,
                    })
                  }
                >
                  Download
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* 7. Changelog & Notes Index */}
        <section id="changelog" className="gw-obs-band">
          <div className="gw-obs-container">
            <div className="gw-obs-section-bar">
              <h2 className="gw-obs-h2">Changelog and notes</h2>
              <button
                type="button"
                className="gw-obs-inline-link"
                onClick={() => setActiveNote(RELEASE_NOTES[0])}
              >
                <span>All releases</span>
                <ArrowRight size={15} aria-hidden="true" />
              </button>
            </div>

            <div className="gw-obs-blog-grid">
              <button
                type="button"
                className="gw-obs-featured-post"
                onClick={() => setActiveNote(RELEASE_NOTES[0])}
              >
                <BrowserFrame
                  src={RELEASE_NOTES[0].image}
                  alt="Gatewright overview showing 80 verified of 557 raw alerts"
                  url={RELEASE_NOTES[0].url}
                  tag={RELEASE_NOTES[0].tag}
                />
                <div className="gw-obs-post-meta">{RELEASE_NOTES[0].meta}</div>
                <h3 className="gw-obs-featured-title">{RELEASE_NOTES[0].title}</h3>
                <p className="gw-obs-post-excerpt">{RELEASE_NOTES[0].excerpt}</p>
              </button>

              <div className="gw-obs-post-list">
                {RELEASE_NOTES.slice(1).map((note) => (
                  <button
                    key={note.id}
                    type="button"
                    className="gw-obs-post-item"
                    onClick={() => setActiveNote(note)}
                  >
                    <div>
                      <div className="gw-obs-post-meta" style={{ marginTop: 0 }}>
                        {note.meta}
                      </div>
                      <h3 className="gw-obs-post-item-title">{note.title}</h3>
                      <p className="gw-obs-post-excerpt" style={{ marginTop: 8 }}>
                        {note.excerpt}
                      </p>
                    </div>
                    <div className="gw-obs-post-thumb">
                      <img src={note.image} alt={note.title} />
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* 8. Closing Panel */}
        <section className="gw-obs-band">
          <div className="gw-obs-container">
            <div className="gw-obs-closing-panel">
              <h2 className="gw-obs-closing-title">
                Audit your first repo
                <br />
                before lunch.
              </h2>
              <p className="gw-obs-closing-copy">
                Inspect verified proof chains locally or trigger a repository scan directly in the
                workbench above.
              </p>
              <div className="gw-obs-closing-actions">
                <button
                  type="button"
                  className="gw-obs-btn-primary"
                  onClick={() => scrollToSection("workspace")}
                >
                  Open Workbench
                </button>
                <button
                  type="button"
                  className="gw-obs-btn-secondary"
                  onClick={() => setActiveDocId("ownership")}
                >
                  Read the docs
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* 9. Footer */}
      <footer className="gw-obs-footer">
        <div className="gw-obs-container">
          <div className="gw-obs-footer-top">
            <div>
              <div className="gw-obs-brand" style={{ padding: 0, cursor: "default" }}>
                <GatewrightMark size={22} />
                <span>Gatewright</span>
              </div>
              <p className="gw-obs-footer-desc">
                Local-first agentic security auditing enforced by Ownership Gate and Evidence Gate.
              </p>
            </div>

            <div>
              <h3 className="gw-obs-footer-col-title">Docs</h3>
              <ul className="gw-obs-footer-links">
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => setActiveDocId("ownership")}
                  >
                    Ownership Gate
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => setActiveDocId("blueprint")}
                  >
                    AST Slicing
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => setActiveDocId("replay")}
                  >
                    Evidence Replay
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => setActiveDocId("cli")}
                  >
                    CLI Reference
                  </button>
                </li>
              </ul>
            </div>

            <div>
              <h3 className="gw-obs-footer-col-title">Workbench</h3>
              <ul className="gw-obs-footer-links">
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => openRoomInWorkbench("sunroom")}
                  >
                    Overview &amp; Metrics
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => openRoomInWorkbench("blueprint")}
                  >
                    Dual AST Graph
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => openRoomInWorkbench("vault")}
                  >
                    Findings &amp; Replay
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => openRoomInWorkbench("gatehouse")}
                  >
                    Ownership Proof
                  </button>
                </li>
              </ul>
            </div>

            <div>
              <h3 className="gw-obs-footer-col-title">Project</h3>
              <ul className="gw-obs-footer-links">
                <li>
                  <a
                    className="gw-obs-footer-link"
                    href={REPO_URL}
                    target="_blank"
                    rel="noreferrer"
                  >
                    GitHub Repository
                  </a>
                </li>
                <li>
                  <a
                    className="gw-obs-footer-link"
                    href={`${REPO_URL}/issues`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Issue Tracker
                  </a>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={() => scrollToSection("changelog")}
                  >
                    Release Notes
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className="gw-obs-footer-link"
                    onClick={onOpenPorch}
                  >
                    Classic Porch (/)
                  </button>
                </li>
              </ul>
            </div>
          </div>

          <div className="gw-obs-footer-bottom">
            <span>© 2026 Gatewright. Local-first security verification engine.</span>
            <div className="gw-obs-footer-social">
              <a
                className="gw-obs-footer-link"
                href={REPO_URL}
                target="_blank"
                rel="noreferrer"
              >
                Source
              </a>
              <button
                type="button"
                className="gw-obs-footer-link"
                onClick={() => scrollToSection("workspace")}
              >
                Workbench
              </button>
              <button
                type="button"
                className="gw-obs-footer-link"
                onClick={() => setActiveDocId("ownership")}
              >
                Docs
              </button>
            </div>
          </div>
        </div>
      </footer>

      {/* Search Modal */}
      {searchOpen && (
        <div
          className="gw-obs-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Search Gatewright documentation and workbench"
          onClick={() => setSearchOpen(false)}
        >
          <div className="gw-obs-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="gw-obs-dialog-head">
              <strong>Search Gatewright</strong>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => setSearchOpen(false)}
                aria-label="Close search"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
            <input
              type="search"
              autoFocus
              className="gw-obs-search-input"
              placeholder="Search Ownership Gate, Replay, AST slicing, CLI..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <div className="gw-obs-search-results">
              {searchItems.length === 0 ? (
                <p style={{ color: "#d6d6d5", padding: "16px 0", margin: 0 }}>
                  No matching Gatewright topic found.
                </p>
              ) : (
                searchItems.map((item) => (
                  <button
                    key={item.title}
                    type="button"
                    className="gw-obs-search-row"
                    onClick={item.action}
                  >
                    <div>
                      <div style={{ fontWeight: 500, color: "#faf8f9" }}>{item.title}</div>
                      <div style={{ fontSize: 13, color: "#d6d6d5", marginTop: 4 }}>
                        {item.desc}
                      </div>
                    </div>
                    <span className="gw-obs-badge-ours">{item.kind}</span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Docs Quick Reference Modal */}
      {activeDocId && (
        <div
          className="gw-obs-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Gatewright Documentation"
          onClick={() => setActiveDocId(null)}
        >
          <div className="gw-obs-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="gw-obs-dialog-head">
              <strong>Documentation · {currentDoc.badge}</strong>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => setActiveDocId(null)}
                aria-label="Close documentation"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 16 }}>
              {DOC_TOPICS.map((topic) => (
                <button
                  key={topic.id}
                  type="button"
                  className={
                    topic.id === currentDoc.id ? "gw-obs-btn-primary" : "gw-obs-btn-secondary"
                  }
                  style={{ padding: "8px 14px" }}
                  onClick={() => setActiveDocId(topic.id)}
                >
                  {topic.badge}
                </button>
              ))}
            </div>

            <h3 className="gw-obs-h3" style={{ marginTop: 22, fontSize: 24 }}>
              {currentDoc.title}
            </h3>
            <p style={{ color: "#e5e5e4", marginTop: 12 }}>{currentDoc.summary}</p>

            <div className="gw-obs-cmd-box" style={{ maxWidth: "100%", marginTop: 16 }}>
              <code className="gw-obs-cmd-code">$ {currentDoc.command}</code>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => handleCopy(currentDoc.id, currentDoc.command)}
              >
                {copiedId === currentDoc.id ? "Copied" : "Copy"}
              </button>
            </div>

            <ul className="gw-obs-compare-list" style={{ marginTop: 18 }}>
              {currentDoc.details.map((line) => (
                <li key={line} className="gw-obs-compare-row">
                  <span className="gw-obs-compare-mark" aria-hidden="true">
                    <Check size={14} />
                  </span>
                  <span>{line}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Release Note / Engineering Note Modal */}
      {activeNote && (
        <div
          className="gw-obs-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={activeNote.title}
          onClick={() => setActiveNote(null)}
        >
          <div className="gw-obs-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="gw-obs-dialog-head">
              <span>{activeNote.meta}</span>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => setActiveNote(null)}
                aria-label="Close release note"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
            <h3 className="gw-obs-h3" style={{ marginTop: 18, fontSize: 26 }}>
              {activeNote.title}
            </h3>
            <div style={{ marginTop: 18 }}>
              <BrowserFrame
                src={activeNote.image}
                alt={activeNote.title}
                url={activeNote.url}
                tag={activeNote.tag}
              />
            </div>
            <div style={{ marginTop: 18, display: "flex", flexDirection: "column", gap: 12 }}>
              {activeNote.body.map((para) => (
                <p key={para} style={{ margin: 0, color: "#e5e5e4", lineHeight: 1.6 }}>
                  {para}
                </p>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Platform Download Modal */}
      {platformModal && (
        <div
          className="gw-obs-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={platformModal.name}
          onClick={() => setPlatformModal(null)}
        >
          <div className="gw-obs-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="gw-obs-dialog-head">
              <strong>{platformModal.name}</strong>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => setPlatformModal(null)}
                aria-label="Close installer"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
            <p style={{ color: "#d6d6d5", marginTop: 14 }}>{platformModal.notes}</p>
            <div className="gw-obs-cmd-box" style={{ maxWidth: "100%", marginTop: 16 }}>
              <code className="gw-obs-cmd-code">$ {platformModal.command}</code>
              <button
                type="button"
                className="gw-obs-btn-compact"
                onClick={() => handleCopy("platform", platformModal.command)}
              >
                {copiedId === "platform" ? "Copied" : "Copy"}
              </button>
            </div>
            <div style={{ marginTop: 20, display: "flex", gap: 12, flexWrap: "wrap" }}>
              {platformModal.isUi && (
                <button
                  type="button"
                  className="gw-obs-btn-primary"
                  onClick={() => {
                    setPlatformModal(null);
                    scrollToSection("workspace");
                  }}
                >
                  Open Embedded Workbench
                </button>
              )}
              <a
                className="gw-obs-btn-secondary"
                href={REPO_URL}
                target="_blank"
                rel="noreferrer"
              >
                View source repository
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
