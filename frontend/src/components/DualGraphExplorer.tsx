import React, { useMemo, useState } from "react";
import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import type { AssetRecord, ExplorationNodeRecord, GraphResponse } from "../types";

interface Props {
  graph: GraphResponse | null;
}

interface PositionedItem {
  id: string;
  label: string;
  sub: string;
  kind: string;
  status: string;
  x: number;
  y: number;
  raw: ExplorationNodeRecord | AssetRecord;
}

const NODE_COLORS: Record<string, string> = {
  intent: "var(--terracotta)",
  fact: "var(--sage)",
  finding: "var(--amber)",
  goal: "var(--slate)",
  repo: "var(--terracotta)",
  domain: "var(--terracotta)",
  app: "var(--terracotta)",
  file: "var(--slate)",
  dependency: "var(--amber)",
  endpoint: "var(--sage)",
  ip: "var(--sage)",
};

export const DualGraphExplorer: React.FC<Props> = ({ graph }) => {
  const [surface, setSurface] = useState<"exploration" | "assets">("exploration");
  const [kindFilter, setKindFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 24, y: 24 });
  const [dragging, setDragging] = useState(false);
  const [dragOrigin, setDragOrigin] = useState({ x: 0, y: 0 });
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { items, links, kinds } = useMemo(() => {
    if (!graph) return { items: [], links: [], kinds: [] as string[] };

    if (surface === "exploration") {
      const q = query.trim().toLowerCase();
      const rawNodes = graph.nodes.filter(
        (n) =>
          (kindFilter === "all" || n.kind === kindFilter) &&
          (!q || `${n.title} ${n.intent_type || ""} ${n.kind}`.toLowerCase().includes(q))
      );
      const intents = rawNodes.filter((n) => n.kind === "intent").slice(0, 24);
      const facts = rawNodes.filter((n) => n.kind === "fact").slice(0, 24);
      const others = rawNodes
        .filter((n) => n.kind !== "intent" && n.kind !== "fact")
        .slice(0, 24);
      const shown = [...intents, ...facts, ...others];
      const byCol: Record<string, ExplorationNodeRecord[]> = {
        intent: [],
        fact: [],
        finding: [],
      };
      for (const n of shown) {
        (byCol[n.kind] ||= []).push(n);
      }

      const cols = ["intent", "fact", "finding"];
      const pos: PositionedItem[] = [];
      const posMap = new Map<string, PositionedItem>();
      cols.forEach((col, cIdx) => {
        const list = byCol[col] || [];
        list.forEach((n, rIdx) => {
          const item: PositionedItem = {
            id: n.id,
            label: n.title.slice(0, 26),
            sub: n.intent_type || n.kind,
            kind: n.kind,
            status: n.status,
            x: cIdx * 310 + 30,
            y: rIdx * 92 + 20,
            raw: n,
          };
          pos.push(item);
          posMap.set(n.id, item);
        });
      });

      const edgeLinks = graph.edges
        .filter((e) => posMap.has(e.from_node_id) && posMap.has(e.to_node_id))
        .map((e) => ({
          id: e.id,
          from: posMap.get(e.from_node_id)!,
          to: posMap.get(e.to_node_id)!,
          label: e.edge_type,
        }));

      const distinctKinds = Array.from(new Set(graph.nodes.map((n) => n.kind)));
      return { items: pos, links: edgeLinks, kinds: distinctKinds };
    }

    // Asset Graph
    const q = query.trim().toLowerCase();
    const rawAssets = graph.assets
      .filter(
        (a) =>
          (kindFilter === "all" || a.kind === kindFilter) &&
          (!q || `${a.name} ${a.kind}`.toLowerCase().includes(q))
      )
      .slice(0, 48);
    const roots = rawAssets.filter((a) => !a.parent_id);
    const children = rawAssets.filter((a) => a.parent_id);
    const pos: PositionedItem[] = [];
    const posMap = new Map<string, PositionedItem>();

    roots.forEach((a, idx) => {
      const item: PositionedItem = {
        id: a.id,
        label: a.name.slice(0, 26),
        sub: a.kind,
        kind: a.kind,
        status: "asset",
        x: 40,
        y: idx * 96 + 30,
        raw: a,
      };
      pos.push(item);
      posMap.set(a.id, item);
    });

    children.forEach((a, idx) => {
      const col = 1 + (idx % 2);
      const row = Math.floor(idx / 2);
      const item: PositionedItem = {
        id: a.id,
        label: a.name.split("/").slice(-2).join("/").slice(0, 28),
        sub: a.kind,
        kind: a.kind,
        status: "asset",
        x: col * 300 + 40,
        y: row * 86 + 24,
        raw: a,
      };
      pos.push(item);
      posMap.set(a.id, item);
    });

    const assetLinks = children
      .filter((a) => a.parent_id && posMap.has(a.parent_id))
      .map((a) => ({
        id: `parent_${a.id}`,
        from: posMap.get(a.parent_id!)!,
        to: posMap.get(a.id)!,
        label: "contains",
      }));

    const distinctKinds = Array.from(new Set(graph.assets.map((a) => a.kind)));
    return { items: pos, links: assetLinks, kinds: distinctKinds };
  }, [graph, surface, kindFilter, query]);

  const selectedItem = items.find((i) => i.id === selectedId) || null;

  return (
    <div className="bento-grid">
      <section className="glass-panel col-12" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            <div className="neu-track">
              <button
                type="button"
                className={`neu-tab ${surface === "exploration" ? "active" : ""}`}
                onClick={() => {
                  setSurface("exploration");
                  setKindFilter("all");
                  setSelectedId(null);
                }}
              >
                Detective Trail ({graph?.nodes.length ?? 0})
              </button>
              <button
                type="button"
                className={`neu-tab ${surface === "assets" ? "active" : ""}`}
                onClick={() => {
                  setSurface("assets");
                  setKindFilter("all");
                  setSelectedId(null);
                }}
              >
                House Inventory ({graph?.assets.length ?? 0})
              </button>
            </div>

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className={`neu-tab ${kindFilter === "all" ? "active" : ""}`}
                style={{ padding: "5px 10px", fontSize: 12 }}
                onClick={() => setKindFilter("all")}
              >
                All
              </button>
              {kinds.map((k) => (
                <button
                  key={k}
                  type="button"
                  className={`neu-tab ${kindFilter === k ? "active" : ""}`}
                  style={{ padding: "5px 10px", fontSize: 12 }}
                  onClick={() => setKindFilter(k)}
                >
                  {k}
                </button>
              ))}
            </div>

            <input
              aria-label="Filter graph nodes"
              className="neu-input"
              style={{ padding: "6px 12px", fontSize: 12.5, minWidth: 180 }}
              placeholder="Filter nodes..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="neu-btn" onClick={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}>
              <ZoomIn size={14} />
            </button>
            <button type="button" className="neu-btn" onClick={() => setZoom((z) => Math.max(0.45, +(z - 0.15).toFixed(2)))}>
              <ZoomOut size={14} />
            </button>
            <button
              type="button"
              className="neu-btn"
              onClick={() => {
                setZoom(1);
                setPan({ x: 24, y: 24 });
              }}
            >
              <Maximize2 size={14} />
              <span>Reset</span>
            </button>
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: selectedItem ? "1fr 340px" : "1fr", gap: 16 }}>
          <div
            className="graph-canvas-wrap"
            style={{ cursor: dragging ? "grabbing" : "grab" }}
            onMouseDown={(e) => {
              setDragging(true);
              setDragOrigin({ x: e.clientX - pan.x, y: e.clientY - pan.y });
            }}
            onMouseMove={(e) => {
              if (!dragging) return;
              setPan({ x: e.clientX - dragOrigin.x, y: e.clientY - dragOrigin.y });
            }}
            onMouseUp={() => setDragging(false)}
            onMouseLeave={() => setDragging(false)}
            onWheel={(e) => {
              e.preventDefault();
              setZoom((z) => Math.min(2, Math.max(0.45, +(z + (e.deltaY < 0 ? 0.08 : -0.08)).toFixed(2))));
            }}
          >
            <svg width="100%" height="100%">
              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {links.map((lk) => {
                  const x1 = lk.from.x + 220;
                  const y1 = lk.from.y + 34;
                  const x2 = lk.to.x;
                  const y2 = lk.to.y + 34;
                  const cx = (x1 + x2) / 2;
                  return (
                    <g key={lk.id}>
                      <path
                        d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke="var(--text-muted)"
                        strokeOpacity="0.45"
                        strokeWidth="1.8"
                      />
                    </g>
                  );
                })}

                {items.map((node) => {
                  const active = node.id === selectedId;
                  const accent = NODE_COLORS[node.kind] || "var(--terracotta)";
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      style={{ cursor: "pointer" }}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedId(node.id);
                      }}
                    >
                      <rect
                        width="220"
                        height="68"
                        rx="16"
                        fill="var(--glass-bg-strong)"
                        stroke={active ? "var(--terracotta)" : "var(--glass-border)"}
                        strokeWidth={active ? 2.4 : 1.2}
                      />
                      <rect x="0" y="14" width="4" height="40" rx="2" fill={accent} />
                      <text
                        x="16"
                        y="24"
                        fill="var(--text-muted)"
                        style={{ fontSize: 10, fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase" }}
                      >
                        {node.sub} · {node.status}
                      </text>
                      <text
                        x="16"
                        y="47"
                        fill="var(--text-main)"
                        style={{ fontSize: 12.5, fontWeight: 600 }}
                      >
                        {node.label}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>

          {selectedItem && (
            <aside className="glass-panel glass-panel-tight" style={{ display: "flex", flexDirection: "column", gap: 12, maxHeight: 540, overflowY: "auto" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="section-label">Node Inspector</span>
                <button
                  type="button"
                  className="neu-btn"
                  style={{ padding: "4px 9px", fontSize: 11.5 }}
                  onClick={() => setSelectedId(null)}
                >
                  Close
                </button>
              </div>
              <h3 className="display-title" style={{ fontSize: "1.05rem" }}>
                {selectedItem.label}
              </h3>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {selectedItem.id}
              </div>
              <pre className="code-box">{JSON.stringify(selectedItem.raw, null, 2)}</pre>
            </aside>
          )}
        </div>
      </section>
    </div>
  );
};
