export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ThemeMode = "daylight" | "hearth";
export type RoomId = "sunroom" | "blueprint" | "vault" | "gatehouse" | "watchtower";

export interface TaskSummary {
  id: string;
  target: string;
  mode: "repo" | "url";
  status: "pending" | "running" | "completed" | "failed";
  phase: string;
  budget: Record<string, number>;
  usage: Record<string, number>;
  threat_model_md: string | null;
  error: string | null;
  created_at: string;
  updated_at: string;
}

export interface GoalRecord {
  id: string;
  task_id: string;
  title: string;
  description: string;
  status: string;
  evidence_refs: string[];
}

export interface ConstraintRecord {
  id: string;
  task_id: string;
  kind: string;
  rule: string;
  enforced_in: string;
}

export interface AssetRecord {
  id: string;
  task_id: string;
  kind: string;
  name: string;
  parent_id: string | null;
  dedup_key: string;
  metadata: Record<string, unknown>;
}

export interface ExplorationNodeRecord {
  id: string;
  task_id: string;
  kind: "goal" | "intent" | "fact" | "finding" | "hint";
  title: string;
  status: string;
  direction_key: string | null;
  intent_type: string | null;
  claimed_by: string | null;
  payload: Record<string, unknown>;
  result: Record<string, unknown>;
  step_index: number;
  created_at: string;
}

export interface ExplorationEdgeRecord {
  id: string;
  task_id: string;
  from_node_id: string;
  to_node_id: string;
  edge_type: "spawns" | "derived_from" | "yields" | "proves";
}

export interface AnchorRecord {
  id: string;
  task_id: string;
  node_id: string;
  asset_id: string;
  relation: string;
}

export interface CoverageRecord {
  id: string;
  task_id: string;
  direction_key: string;
  direction_type: string;
  status: "uncovered" | "in_progress" | "covered" | "blocked";
  asset_id: string | null;
  intent_node_id: string | null;
}

export interface ActivityRecord {
  id: string;
  task_id: string;
  actor: string;
  action: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface FindingRecord {
  id: string;
  task_id: string;
  fingerprint: string;
  tool: string;
  rule_id: string;
  title: string;
  severity: Severity;
  message: string;
  file: string | null;
  line: number | null;
  end_line: number | null;
  snippet: string | null;
  secret_fingerprint: string | null;
  cwe: string[];
  references: string[];
  status: "confirmed" | "unconfirmed" | "rejected";
  reachability: string;
  triage_note: string | null;
  fix_patch: string | null;
  asset_id: string | null;
  node_id: string | null;
}

export interface EvidenceRecord {
  id: string;
  task_id: string;
  finding_id: string;
  kind: string;
  location: string | null;
  quote: string | null;
  replay_command: string | null;
  expected: string | null;
  actual: string | null;
  http_request: string | null;
  http_response: string | null;
  validator_verdict: "pending" | "confirmed" | "demoted";
  validator_notes: string | null;
}

export interface GraphResponse {
  task: TaskSummary;
  scope: ScopeArtifact | null;
  goals: GoalRecord[];
  constraints: ConstraintRecord[];
  assets: AssetRecord[];
  nodes: ExplorationNodeRecord[];
  edges: ExplorationEdgeRecord[];
  anchors: AnchorRecord[];
  coverage: CoverageRecord[];
  activity: ActivityRecord[];
}

export interface FindingsResponse {
  confirmed_total: number;
  appendix_total: number;
  confirmed: FindingRecord[];
  appendix: FindingRecord[];
  evidence_by_finding: Record<string, EvidenceRecord[]>;
}

export interface OwnershipChallenge {
  domain: string;
  token: string;
  dns_record_name: string;
  well_known_path: string;
  meta_tag_name: string;
}

export interface ScopeArtifact {
  task_id: string;
  mode: string;
  allowed_hosts: string[];
  excluded_paths: string[];
  banned_classes: string[];
  rate_limit_rps: number;
  deep_opt_in: boolean;
  window_start: string;
  window_end: string;
  ownership_proof: Record<string, unknown>;
  signature: string;
}

export interface StreamEvent {
  type: string;
  timestamp: string;
  [key: string]: unknown;
}
