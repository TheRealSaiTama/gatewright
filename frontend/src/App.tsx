import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  getTaskFindings,
  getTaskGraph,
  listTasks,
  SSE_EVENT_TYPES,
  startTask,
} from "./api";
import { BungalowHeader } from "./components/BungalowHeader";
import { DualGraphExplorer } from "./components/DualGraphExplorer";
import { EvidenceVault } from "./components/EvidenceVault";
import { GatehouseView } from "./components/GatehouseView";
import { RoomNav } from "./components/RoomNav";
import { SunroomView } from "./components/SunroomView";
import { WatchtowerView } from "./components/WatchtowerView";
import type {
  FindingsResponse,
  GraphResponse,
  RoomId,
  ScopeArtifact,
  Severity,
  StreamEvent,
  TaskSummary,
  ThemeMode,
} from "./types";

export const App: React.FC = () => {
  const [theme, setTheme] = useState<ThemeMode>("daylight");
  const [activeRoom, setActiveRoom] = useState<RoomId>("sunroom");
  const [vaultSeverity, setVaultSeverity] = useState<Severity | "all">("all");

  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string>("");
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [findings, setFindings] = useState<FindingsResponse | null>(null);
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  const [mode, setMode] = useState<"repo" | "url">("repo");
  const [target, setTarget] = useState("https://github.com/juice-shop/juice-shop");
  const [selectedScanners, setSelectedScanners] = useState<string[]>([
    "gitleaks",
    "semgrep",
    "trivy",
    "osv-scanner",
  ]);
  const [attachedScope, setAttachedScope] = useState<ScopeArtifact | null>(null);
  const [launching, setLaunching] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const loadTaskDetails = useCallback(async (taskId: string) => {
    if (!taskId) return;
    try {
      const [g, f] = await Promise.all([
        getTaskGraph(taskId),
        getTaskFindings(taskId),
      ]);
      setGraph(g);
      setFindings(f);
    } catch {
      // Ignore transient poll errors during initialization
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const res = await listTasks();
      setTasks(res.tasks);
      if (res.tasks.length > 0 && !selectedTaskId) {
        setSelectedTaskId(res.tasks[0].id);
      }
    } catch {
      // Ignore if backend unavailable yet
    }
  }, [selectedTaskId]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedTaskId) return;
    loadTaskDetails(selectedTaskId);

    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }
    setEvents([]);
    const es = new EventSource(`/tasks/${encodeURIComponent(selectedTaskId)}/events`);
    esRef.current = es;
    setSseConnected(true);

    const onEvent = (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as StreamEvent;
        setEvents((prev) => [...prev.slice(-199), parsed]);
      } catch {
        // ignore malformed frame
      }
      loadTaskDetails(selectedTaskId);
    };

    for (const evtType of SSE_EVENT_TYPES) {
      es.addEventListener(evtType, onEvent as EventListener);
    }
    es.addEventListener("task_finished", () => {
      setSseConnected(false);
      es.close();
      refreshAll();
      loadTaskDetails(selectedTaskId);
    });
    es.addEventListener("task_failed", () => {
      setSseConnected(false);
      es.close();
      refreshAll();
      loadTaskDetails(selectedTaskId);
    });
    es.onerror = () => {
      setSseConnected(false);
      es.close();
    };

    return () => {
      setSseConnected(false);
      es.close();
    };
  }, [selectedTaskId, loadTaskDetails, refreshAll]);

  async function handleLaunch() {
    setLaunching(true);
    setLaunchError(null);
    try {
      const res = await startTask({
        target: target.trim(),
        mode,
        only: mode === "repo" ? selectedScanners : undefined,
        scope: mode === "url" ? attachedScope : undefined,
      });
      await refreshAll();
      setSelectedTaskId(res.task_id);
      setActiveRoom("sunroom");
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : String(err));
    } finally {
      setLaunching(false);
    }
  }

  function handleToggleScanner(name: string) {
    setSelectedScanners((prev) =>
      prev.includes(name)
        ? prev.length > 1
          ? prev.filter((s) => s !== name)
          : prev
        : [...prev, name]
    );
  }

  return (
    <div className="bungalow-stage">
      <div className="bungalow-shell">
        <BungalowHeader
          theme={theme}
          onToggleTheme={() =>
            setTheme((t) => (t === "daylight" ? "hearth" : "daylight"))
          }
          tasks={tasks}
          selectedTaskId={selectedTaskId}
          onSelectTask={(id) => setSelectedTaskId(id)}
          onRefresh={() => {
            refreshAll();
            if (selectedTaskId) loadTaskDetails(selectedTaskId);
          }}
          mode={mode}
          onChangeMode={setMode}
          target={target}
          onChangeTarget={setTarget}
          selectedScanners={selectedScanners}
          onToggleScanner={handleToggleScanner}
          attachedScope={attachedScope}
          onOpenGatehouse={() => setActiveRoom("gatehouse")}
          onLaunch={handleLaunch}
          launching={launching}
          launchError={launchError}
          sseConnected={sseConnected}
        />

        <RoomNav
          activeRoom={activeRoom}
          onSelectRoom={(r) => {
            if (r !== "vault") setVaultSeverity("all");
            setActiveRoom(r);
          }}
          confirmedCount={findings?.confirmed_total ?? 0}
          appendixCount={findings?.appendix_total ?? 0}
          nodeCount={graph?.nodes.length ?? 0}
        />

        <main>
          {activeRoom === "sunroom" && (
            <SunroomView
              graph={graph}
              findings={findings}
              events={events}
              onInspectVault={(sev) => {
                setVaultSeverity(sev || "all");
                setActiveRoom("vault");
              }}
              onOpenBlueprint={() => setActiveRoom("blueprint")}
            />
          )}

          {activeRoom === "blueprint" && <DualGraphExplorer graph={graph} />}

          {activeRoom === "vault" && (
            <EvidenceVault findings={findings} initialSeverity={vaultSeverity} />
          )}

          {activeRoom === "gatehouse" && (
            <GatehouseView
              onAttachScope={(verifiedUrl, scope) => {
                setAttachedScope(scope);
                setTarget(verifiedUrl);
                setMode("url");
                setActiveRoom("sunroom");
              }}
            />
          )}

          {activeRoom === "watchtower" && <WatchtowerView graph={graph} />}
        </main>
      </div>
    </div>
  );
};
