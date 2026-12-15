import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  getTaskFindings,
  getTaskGraph,
  listTasks,
  SSE_EVENT_TYPES,
  startTask,
} from "./api";
import { ArchitecturalLanding } from "./components/ArchitecturalLanding";
import { BungalowHeader } from "./components/BungalowHeader";
import { DualGraphExplorer } from "./components/DualGraphExplorer";
import { EvidenceVault } from "./components/EvidenceVault";
import { GatehouseView } from "./components/GatehouseView";
import { LandingPage } from "./components/LandingPage";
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

type RouteView = "architectural" | "landing" | "console";

function readRouteView(): RouteView {
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  if (path === "/landing") return "architectural";
  const params = new URLSearchParams(window.location.search);
  if (params.get("view") === "console") return "console";
  return "landing";
}

export const App: React.FC = () => {
  const [theme, setTheme] = useState<ThemeMode>("daylight");
  const [view, setView] = useState<RouteView>(readRouteView);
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

  const selectedRef = useRef(selectedTaskId);
  selectedRef.current = selectedTaskId;

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const navigateView = useCallback((nextView: RouteView, room?: RoomId) => {
    if (room) setActiveRoom(room);
    setView(nextView);
    const targetUrl =
      nextView === "architectural"
        ? "/landing"
        : nextView === "console"
          ? "/?view=console"
          : "/";
    if (`${window.location.pathname}${window.location.search}` !== targetUrl) {
      window.history.pushState({}, "", targetUrl);
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);

  useEffect(() => {
    const onPopState = () => setView(readRouteView());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const loadTaskDetails = useCallback(async (taskId: string) => {
    if (!taskId) return;
    try {
      const [g, f] = await Promise.all([
        getTaskGraph(taskId),
        getTaskFindings(taskId),
      ]);
      if (selectedRef.current !== taskId) return;
      setGraph(g);
      setFindings(f);
      if (g.task.status !== "running") {
        setEvents(
          (g.activity || []).map((a) => ({
            type: a.action,
            timestamp: a.created_at,
            actor: a.actor,
            ...a.detail,
          }))
        );
      }
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const res = await listTasks();
      setTasks(res.tasks);
      if (res.tasks.length > 0 && !selectedRef.current) {
        setSelectedTaskId(res.tasks[0].id);
      }
    } catch {
      // Ignore if backend unavailable
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const selectedTask = tasks.find((t) => t.id === selectedTaskId);
  const selectedStatus = selectedTask?.status;

  useEffect(() => {
    if (!selectedTaskId) return;
    loadTaskDetails(selectedTaskId);

    // Only open a live EventSource stream while the task is actively running.
    if (selectedStatus !== "running") {
      setSseConnected(false);
      return;
    }

    setEvents([]);
    const es = new EventSource(`/tasks/${encodeURIComponent(selectedTaskId)}/events`);
    setSseConnected(true);

    let pendingTimer: number | null = null;
    const scheduleRefresh = () => {
      if (pendingTimer !== null) return;
      pendingTimer = window.setTimeout(() => {
        pendingTimer = null;
        loadTaskDetails(selectedTaskId);
      }, 900);
    };

    const onEvent = (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as StreamEvent;
        setEvents((prev) => [...prev.slice(-199), parsed]);
      } catch {
        // ignore malformed frame
      }
      scheduleRefresh();
    };

    const finish = () => {
      setSseConnected(false);
      es.close();
      if (pendingTimer !== null) {
        window.clearTimeout(pendingTimer);
        pendingTimer = null;
      }
      refreshAll();
      loadTaskDetails(selectedTaskId);
    };

    for (const evtType of SSE_EVENT_TYPES) {
      if (evtType === "task_finished" || evtType === "task_failed") continue;
      es.addEventListener(evtType, onEvent as EventListener);
    }
    es.addEventListener("task_finished", finish);
    es.addEventListener("task_failed", finish);
    es.onerror = () => {
      setSseConnected(false);
      es.close();
    };

    return () => {
      setSseConnected(false);
      if (pendingTimer !== null) window.clearTimeout(pendingTimer);
      es.close();
    };
  }, [selectedTaskId, selectedStatus, loadTaskDetails, refreshAll]);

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
      if (view !== "architectural") {
        navigateView("console", "sunroom");
      }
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

  if (view === "architectural") {
    return (
      <ArchitecturalLanding
        tasks={tasks}
        selectedTaskId={selectedTaskId}
        onSelectTask={(id) => setSelectedTaskId(id)}
        onRefresh={() => {
          refreshAll();
          if (selectedTaskId) loadTaskDetails(selectedTaskId);
        }}
        graph={graph}
        findings={findings}
        events={events}
        sseConnected={sseConnected}
        mode={mode}
        onChangeMode={setMode}
        target={target}
        onChangeTarget={setTarget}
        selectedScanners={selectedScanners}
        onToggleScanner={handleToggleScanner}
        attachedScope={attachedScope}
        onAttachScope={(verifiedUrl, scope) => {
          setAttachedScope(scope);
          setTarget(verifiedUrl);
          setMode("url");
          setActiveRoom("sunroom");
        }}
        onLaunch={handleLaunch}
        launching={launching}
        launchError={launchError}
        activeRoom={activeRoom}
        onSelectRoom={(r) => {
          if (r !== "vault") setVaultSeverity("all");
          setActiveRoom(r);
        }}
        vaultSeverity={vaultSeverity}
        onInspectVault={(sev) => {
          setVaultSeverity(sev || "all");
          setActiveRoom("vault");
        }}
        onOpenPorch={() => navigateView("landing")}
      />
    );
  }

  return (
    <div className="bungalow-stage">
      <div className="bungalow-shell">
        {view === "landing" ? (
          <LandingPage
            theme={theme}
            onToggleTheme={() =>
              setTheme((t) => (t === "daylight" ? "hearth" : "daylight"))
            }
            tasks={tasks}
            findings={findings}
            mode={mode}
            onChangeMode={setMode}
            target={target}
            onChangeTarget={setTarget}
            onLaunch={handleLaunch}
            launching={launching}
            launchError={launchError}
            onEnterConsole={() => navigateView("console", "sunroom")}
            onOpenGatehouse={() => navigateView("console", "gatehouse")}
            onOpenSpec={() => navigateView("architectural")}
          />
        ) : (
          <>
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
              onOpenPorch={() => navigateView("landing")}
              onOpenSpec={() => navigateView("architectural")}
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
          </>
        )}
      </div>
    </div>
  );
};
