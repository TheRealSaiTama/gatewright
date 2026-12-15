import type {
  FindingsResponse,
  GraphResponse,
  OwnershipChallenge,
  ScopeArtifact,
  TaskSummary,
} from "./types";

async function reqJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || data?.detail || `HTTP ${res.status}`);
  }
  return data as T;
}

export function listTasks(): Promise<{ tasks: TaskSummary[] }> {
  return reqJson("/tasks");
}

export function startTask(payload: {
  target: string;
  mode: "repo" | "url";
  only?: string[];
  scope?: ScopeArtifact | null;
}): Promise<{ task_id: string; target: string; mode: string; status: string }> {
  return reqJson("/tasks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function getTaskGraph(taskId: string): Promise<GraphResponse> {
  return reqJson(`/tasks/${encodeURIComponent(taskId)}/graph`);
}

export function getTaskFindings(taskId: string): Promise<FindingsResponse> {
  return reqJson(`/tasks/${encodeURIComponent(taskId)}/findings`);
}

export function createChallenge(target: string): Promise<OwnershipChallenge> {
  return reqJson("/scope/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target }),
  });
}

export function verifyScope(payload: {
  target: string;
  method: "dns_txt" | "well_known" | "meta_tag";
  token: string;
  excluded_paths?: string[];
  rate_limit_rps?: number;
  deep_opt_in?: boolean;
}): Promise<ScopeArtifact> {
  return reqJson("/scope/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export const SSE_EVENT_TYPES = [
  "task_started",
  "goals_seeded",
  "scanner_done",
  "intent_emitted",
  "intent_claimed",
  "intent_done",
  "tool_call",
  "tool_blocked",
  "http_call",
  "http_blocked",
  "finding_validated",
  "goals_proved",
  "resume_reclaimed_intents",
  "task_finished",
  "task_failed",
];
