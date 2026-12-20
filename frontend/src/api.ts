export interface Incident {
  id: string;
  title: string;
  description: string;
  category: string;
  severity: string;
  incident_date: string | null;
  affected: string;
  status: string;
  created_at: string;
  updated_at: string;
  evidence_count?: number;
  quarantine_count?: number;
  assignee?: string | null;
  resolution_type?: string | null;
  resolution?: string | null;
  false_positive?: number;
}

export interface Evidence {
  id: string;
  source_type: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  mime_guess: string;
  received_at: string;
  analysis_status: string;
  trust_status: string;
  provenance: string;
}

export interface QuarantineItem {
  original_name: string;
  sha256: string;
  size_bytes: number;
  reason: string;
  received_at: string;
}

export interface UploadResult {
  outcome: "accepted" | "duplicate" | "quarantined" | "rejected";
  filename: string;
  evidence_id?: string;
  sha256?: string;
  duplicate_of?: string;
  reason?: string;
}

export interface Stats {
  services_active: number;
  services_completed: number;
  services_awaiting_evidence: number;
  services_awaiting_approval: number;
  qa_issues: number;
  unresolved_findings: number;
  integrity_alerts: number;
  incidents_total: number;
  incidents_open: number;
  evidence_total: number;
  quarantined_total: number;
  findings_total: number;
  pending_approvals: number;
}

export type Severity = "info" | "low" | "medium" | "high";

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  classification: "observed" | "inferred";
  evidence_ids: string[];
  observation_ids: string[];
}

export interface Correlation {
  id: string;
  link_type: "direct" | "contextual" | "temporal";
  classification: "observed" | "inferred";
  rule_id: string;
  link_key: string;
  obs_a: string;
  obs_b: string;
  evidence_a: string;
  evidence_b: string;
  explanation: string;
}

export interface Observation {
  id: string;
  evidence_id: string;
  kind: string;
  value: string;
  ts: string | null;
  detail: Record<string, unknown>;
}

export interface AnalysisSummary {
  evidence_analyzed: number;
  evidence_failed: number;
  observations: number;
  findings: number;
  findings_by_severity: Record<Severity, number>;
  correlations: number;
}

export interface AuditEvent {
  incident_id?: string;
  seq: number;
  ts: string;
  actor: string;
  event_type: string;
  detail: Record<string, unknown>;
  prev_hash?: string;
  hash?: string;
}

export interface ChainCheck {
  valid: boolean;
  events: number;
  first_broken_seq: number | null;
  reason: string | null;
}

export interface IntegrityCheck {
  checked: number;
  failed: string[];
  results: { evidence_id: string; status: "match" | "mismatch" | "missing" }[];
}

export type HypothesisStatus = "Strongly supported" | "Supported" | "Unresolved" | "Contradicted" | "Rejected";

export interface SupportItem {
  text: string;
  weight: number;
  basis: "observed" | "inferred";
  evidence_ids: string[];
  finding_ids: string[];
  correlation_ids: string[];
  contradiction_ids: string[];
}

export interface Hypothesis {
  id: string;
  title: string;
  statement: string;
  support: SupportItem[];
  contradict: SupportItem[];
  missing: string[];
  status: HypothesisStatus;
  support_score: number;
  contradict_score: number;
  status_note: string;
}

export interface DebtItem {
  id: string;
  gap: string;
  impact: "Critical" | "High" | "Medium";
  why: string;
  next_step: string;
  obtainable: boolean;
  blocks_action: boolean;
  affects: string[];
  evidence_ids: string[];
  status: string;
  priority: "Critical" | "High" | "Medium";
  recommended_evidence: string;
  blocks_completion: boolean;
}

export interface Contradiction {
  id: string;
  rule_id: string;
  kind: "conflict" | "unconfirmed";
  claim: string;
  conflict: string;
  resolution: string;
  evidence_ids: string[];
  observation_ids: string[];
}

export interface StoryEntry {
  id: string;
  ts: string | null;
  title: string;
  statement: string;
  label: "Observed" | "Inferred" | "Unverified" | "Contradicted";
  event: string;
  certainty: string;
  time_basis: "observed" | "inferred" | "none";
  evidence_ids: string[];
  observation_ids: string[];
  finding_ids: string[];
  correlation_ids: string[];
  basis: string;
}

export interface Challenge {
  id: string;
  target: string;
  kind: string;
  challenge: string;
  level: "blocking" | "advisory";
  recommendation: string;
  evidence_ids: string[];
}

export interface Review {
  challenges: Challenge[];
  blocking: number;
  advisory: number;
  story_entries_checked: number;
  story_entries_failed: number;
  verdict: string;
  independence: string;
}

export interface GraphNode {
  id: string;
  type: "evidence" | "indicator" | "finding" | "hypothesis" | "contradiction" | "gap" | "action" | "verification";
  label: string;
  state: "observed" | "inferred" | "disputed" | "unverified";
  source: string;
  ts: string | null;
  text: string;
  uncertainty: string;
  provenance: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: "derived_from" | "supports" | "contradicts" | "related_to" | "weakens" | "addresses" | "verified_by";
  label: string;
  state: string;
}

export type ClaimVerdict =
  | "Supported"
  | "Partly supported"
  | "Overstated"
  | "Unsupported"
  | "Contradicted"
  | "Cannot assess";

export interface ClaimResult {
  verdict: ClaimVerdict;
  claim_types: string[];
  certainty_language: string[];
  parts: { type: string; verdict: ClaimVerdict; why: string; evidence_ids: string[]; missing: string[]; correction: string }[];
  evidence_ids: string[];
  missing: string[];
  explanation: string;
  suggested_correction: string;
}

export interface Claim {
  id: string;
  text: string;
  source: string;
  verdict: ClaimVerdict;
  validation_status: ClaimVerdict;
  claim_type: "observation" | "inference" | "recommendation";
  reviewer_feedback: string;
  revision_status: "original" | "revision_requested" | "revised" | "revision_insufficient";
  original_text: string | null;
  evidence_ids: string[];
  result: ClaimResult;
}

export interface ManifestItem {
  id: string;
  filename: string;
  source_type: string;
  sha256: string;
  size_bytes: number;
  received_at: string;
  provenance: string;
  trust_status: string;
  lifecycle: string;
  integrity: "verified" | "tampered" | "missing" | "pending" | "quarantined";
  integrity_label: string;
  integrity_checked_at: string | null;
  reason: string | null;
}

export interface Manifest {
  items: ManifestItem[];
  integrity_counts: Record<string, number>;
  note: string;
}

export interface AnalysisRun {
  analysis_id: string;
  evidence_id: string;
  analyzer: string;
  analyzer_version: string;
  status: "completed" | "completed_with_fallback" | "failed" | "skipped";
  observations: number;
  indicators: string[];
  findings: string[];
  warnings: string[];
  errors: string[];
  timestamp: string;
}

export interface QACheck {
  id: number;
  name: string;
  result: "pass" | "fail" | "attention" | "not_applicable" | "not_assessed";
  detail: string;
}

export interface QAIssue {
  id: string;
  check: string;
  level: "blocking" | "disclosed" | "advisory";
  target: string;
  text: string;
  fix: "revise_claim" | "acknowledge" | "fix" | "info";
  ref: string;
  kind: string;
}

export interface QARun {
  run: number;
  created_at: string;
  reasoning_version: number;
  verdict: "Report ready" | "Return for revision";
  checks: QACheck[];
  issues: QAIssue[];
  limitations: { source: string; text: string; target: string; kind: string }[];
}

export interface QAState {
  latest: QARun | null;
  history: { run: number; created_at: string; reasoning_version: number; verdict: string; blocking: number }[];
  limitations: { id: string; target: string; kind: string; note: string; acknowledged_by: string; created_at: string }[];
  stale: boolean;
}

export interface Assessment {
  score: number;
  raw_points: number;
  severity: "Low" | "Medium" | "High" | "Critical";
  confidence: "Low" | "Medium" | "High";
  floor_applied?: boolean;
  confidence_inputs: { source_types: string[]; blocking_gaps: number; contradictions: number; fallback_parser: boolean };
  classification: string;
  verdict: string;
  next_steps: string[];
  factors: { kind: string; label: string; points: number; evidence_ids: string[]; finding_ids: string[]; rule_id: string }[];
  brand_matches: { brand: string; host: string; reason: string; evidence_ids: string[] }[];
  positive_signals: { label: string; evidence_ids: string[] }[];
  negative_signals: { label: string; evidence_ids: string[] }[];
  missing_evidence: { gap: string; recommended_evidence: string; blocks_completion: boolean }[];
  scoring: { severity_bands: Record<string, string>; confidence_rule: string; note: string };
  method: string;
  brand_note: string;
}

export interface ReasoningPayload {
  assessment?: Assessment;
  scoring: { weights: Record<string, number>; labels: string[]; note: string };
  hypotheses: Hypothesis[];
  evidence_debt: DebtItem[];
  contradictions: Contradiction[];
  story: StoryEntry[];
  review: Review;
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  claims: Claim[];
}

export interface GateRule {
  rule: string;
  text: string;
  result: "pass" | "fail";
  note: string;
}

export interface Gate {
  decision: "needs_approval" | "blocked";
  rules: GateRule[];
  failed: string[];
  override_allowed: boolean;
  summary: string;
}

export type ActionStatus =
  | "pending_approval"
  | "blocked"
  | "approved"
  | "rejected"
  | "unverified"
  | "verification_blocked"
  | "executed"
  | "verified"
  | "partly_verified"
  | "verification_failed"
  | "rolled_back";

export interface VerifyCheck {
  check: string;
  result: "pass" | "fail" | "not_verifiable" | "partial" | "blocked";
  detail: string;
}

export interface ActionDetails {
  risk: "low" | "medium" | "high";
  related_findings: { id: string; title: string; severity: string }[];
  evidence_ids: string[];
  expected_outcome: string;
  scope: string;
  rollback: string;
  reversible: boolean;
  approval_requirement: string;
}

export interface ChecklistItem {
  id: string;
  kind: "manual" | "automated";
  step: string;
  why: string;
  status: string;
  references: string[];
}

export interface Checklist {
  items: ChecklistItem[];
  safety: string[];
  summary: string;
}

export interface ResponseAction {
  id: string;
  details: ActionDetails;
  template: string;
  template_name: string;
  risk: "low" | "medium" | "high";
  target: string;
  rationale: string;
  proposed_by: string;
  requested_by?: string | null;
  proposed_at: string;
  status: ActionStatus;
  gate: Gate;
  reasoning_version: number | null;
  approval: { approver: string; note: string; at: string; rejected?: boolean; override_reason: string; overridden_rules: string[] } | null;
  execution: { at: string; note: string; simulated: boolean; sandbox_kind: string } | null;
  verification: { at: string; outcome: "Verified" | "Partially verified" | "Unverified" | "Failed" | "Verification blocked"; checks: VerifyCheck[]; limits: string } | null;
  rollback: { at: string; by: string; reason: string } | null;
}

export interface ActionTemplate {
  id: string;
  name: string;
  target_label: string;
  target_kind: string;
  risk: "low" | "medium" | "high";
  reversible: boolean;
  effect: string;
  rollback: string;
  scope: string;
  targets: string[];
}

export interface SandboxEntry {
  action_id: string;
  kind: string;
  value: string;
  applied_at: string;
  removed_at: string | null;
}

export interface ReasoningBrief {
  version: number;
  hypotheses: Record<string, string>;
  blocking_challenges: number;
  critical_gaps: string[];
  contradictions: number;
}

export interface ReplayStep {
  seq: number;
  ts: string;
  actor: string;
  event: string;
  detail: Record<string, unknown>;
  hash: string;
  decision: boolean;
  known_then?: { evidence_items: number; analysis_runs: number; reasoning: ReasoningBrief | null };
  hindsight?: { newer_versions: number; hypotheses_changed: Record<string, string[]>; blocking_now: number } | null;
}

export interface Replay {
  steps: ReplayStep[];
  decisions: unknown[];
  reasoning_now: ReasoningBrief | null;
  note: string;
}

export interface Proof {
  proof: Record<string, unknown>;
  digest: string;
  note: string;
}

export type ReasoningRun =
  | { version: null }
  | { version: number; created_at: string; stale: boolean; input_digest: string; payload: ReasoningPayload };

export interface CatalogueItem {
  id: string;
  name: string;
  status: "available" | "coming_soon";
  description: string;
  accepts: string;
}
export type ServiceStatus =
  | "received" | "accepted" | "in_progress" | "awaiting_evidence" | "awaiting_approval" | "blocked"
  | "completed" | "completed_with_unresolved_risks" | "partially_completed" | "failed";
export type TaskStatus = "pending" | "running" | "completed" | "degraded" | "failed" | "skipped" | "not_applicable" | "deferred";
export interface ServiceTask {
  id: string;
  name: string;
  description: string;
  component: string;
  fallback: string | null;
  deps: string[];
  required: string;
  criteria: string;
  status: TaskStatus;
  attempt: number;
  max_attempts: number;
  output: Record<string, unknown>;
  error: string | null;
}
export interface ServiceEvent {
  seq: number;
  ts: string;
  event: string;
  task_id: string | null;
  detail: Record<string, unknown>;
}
export interface CompletionDimension {
  dimension: string;
  result: "pass" | "fail" | "attention" | "not_assessed";
  detail: string;
}
export interface Completion {
  status: ServiceStatus;
  dimensions: CompletionDimension[];
  reasons: string[];
  unresolved_risks: string[];
  limitations: { source: string; text: string }[];
  final: boolean;
}
export interface ReportVersion {
  version: number;
  created_at: string;
  service_status: ServiceStatus;
  digest: string;
  pdf_bytes: number;
  html_bytes: number;
}
export interface HistoryItem {
  version: number;
  ts: string;
  kind: string;
  label: string;
  status: ServiceStatus;
  changes: string[];
}
export interface HistoryDetail {
  version: number;
  ts: string;
  kind: string;
  label: string;
  snapshot: Record<string, unknown>;
}
export interface ServicePause {
  task_id: string;
  type: "evidence_request" | "approval" | "escalation";
  message: string;
  items: string[];
}
export interface ServiceSummary {
  id: string;
  incident_id: string;
  service_name: string;
  customer: string;
  request: string;
  status: ServiceStatus;
  created_at: string;
  updated_at: string;
  tasks_done: number;
  tasks_total: number;
}
export interface Service extends Omit<ServiceSummary, "service_name" | "tasks_done" | "tasks_total"> {
  contract: {
    service_name: string;
    scope: string;
    customer_input?: Record<string, string>;
    required_evidence: { item: string; required: boolean; supplied: boolean }[];
    required_tasks: { id: string; name: string; required: string }[];
    required_deliverables: string[];
    acceptance_criteria: string[];
    approval_requirements: string;
    verification_requirements: string;
    completion_conditions: string[];
    completion_status: string;
  };
  pause: ServicePause | null;
  limitations: { source: string; text: string; at: string }[];
  outcome: Completion | null;
  fault: Record<string, unknown> | null;
  tasks: ServiceTask[];
  events: ServiceEvent[];
  actions: ResponseAction[];
}

export const UNAUTH_EVENT = "veritrace-unauthenticated";

export type DayRow = { service_id: string; customer: string; service: string; title: string; status: string; lane: "agents" | "person" | "customer";
  actions_waiting: number; actions_total: number; should_act: boolean; right_call: boolean | null; touches: number; rejected_files: string[] };
export type DayResult = { requests: number; seconds: number; lanes: { agents: number; person: number; customer: number }; rows: DayRow[];
  decisions_for_people: number; right_call: number; judged: number; manual_hours: number; person_minutes: number; note: string };
export type WeeklyReport = { customer: string; days: number; since: string; note: string;
  totals: { opened: number; closed: number; closed_cleanly: number; waiting_on_you: number; fixes_in_review: number; protective_steps_applied: number;
    protective_steps_in_review: number; median_report_s: number | null; claims_verified: number; agent_claims_or_proposals_refused: number };
  needs_from_you: { service_id: string; ask: string }[]; limits: { service_id: string; text: string; source: string }[];
  cases: { service_id: string; service: string; status: string; headline: string; steps_applied: number; steps_in_review: number; report_ready: boolean;
    report_after_s: number | null; waived: boolean; created_at: string }[] };


export type KbKind = "sop" | "workflow" | "tool" | "policy" | "playbook" | "log";
export type KbHit = { ref: string; doc_id: string; title: string; section: string; kind: KbKind; kind_label: string; service: string; score: number; text: string };
export type KbRef = { ref: string; title: string; section: string; score: number };
export type KbStatus = { backend: "chromadb" | "memory"; chromadb_installed: boolean; embedder: string; embedder_model: string; documents: number;
  documents_by_kind: Partial<Record<KbKind, number>>; chunks: number; last_sync: { added_docs: number; removed_docs: number; chunks_embedded: number } | null;
  note: string; kinds: { id: KbKind; label: string }[] };
export type KbDocRow = { id: string; title: string; kind: KbKind; kind_label: string; service: string; sections: number };
export type KbDoc = { id: string; title: string; kind: KbKind; kind_label: string; service: string; sections: { ref: string; section: string; text: string }[] };
export type KbStep = { order: number; id: string; name: string; description: string; tool: string; fallback: string | null; depends_on: string[];
  required: string; done_when: string; template_ref: string | null; refs: string[]; why: string; source: "template" | "ai" };
export type KbPlan = { instruction: string; service: string | null; service_name: string | null; mode: "rules" | "ai"; label: string; note: string; summary: string;
  triage: { service: string; reason: string; source: string; evidence_needed: string[] }; steps: KbStep[]; sources: KbHit[] };
export type Grounding = {
  plan: { sources: KbRef[]; note: string; ts: string; tasks: { id: string; name: string; template: string | null; guidance: KbRef[] }[] } | null;
  failure_advice: { ts: string; task_id: string; task_name: string; suggestion: string; sources: KbRef[] }[];
  unavailable: string[];
};


export type ExposureType = "email" | "password" | "card" | "phone" | "government_id" | "username" | "api_key" | "file" | "other";
export type Exposure = { id: string; incident_id: string; data_type: ExposureType; type_label: string; label: string; fingerprint: string;
  method: "hmac-sha256" | "sha256"; people_affected: number; evidence_id: string | null; recorded_by: string; recorded_at: string; also_in: string[] };
export type ExposureList = { incident_id: string; items: Exposure[]; people_affected_max: number; key_source: string;
  by_type: { data_type: ExposureType; type_label: string; items: number; people_affected: number }[]; types: { id: ExposureType; label: string }[] };
export type ExposureAdd = { added: Exposure[]; duplicates: number; invalid: { position: number; reason: string }[]; seen_elsewhere?: number };
export type ExposureCheck = { found: boolean; checked_as: string[]; sha256?: string; note: string;
  matches: { exposure_id: string; incident_id: string; incident_title: string; data_type: string; label: string; recorded_at: string }[] };

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("X-Requested-With", "veritrace"); // required by the server for every change made with the sign-in cookie
  const r = await fetch(`/api${path}`, { ...init, headers, credentials: "same-origin" });
  if (r.status === 401 && path !== "/auth/login" && path !== "/auth/me") window.dispatchEvent(new Event(UNAUTH_EVENT));
  if (!r.ok) {
    let msg = `${r.status} ${r.statusText}`;
    try {
      const j = await r.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    } catch {
      /* keep the status text */
    }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}


export type RegLevel = "likely" | "possible" | "not_established";
export type RegKind = "cert_in" | "dpdp_board" | "dpdp_principals";
export type RegClock = { kind: RegKind; name: string; starts_at: string; due_at: string; hours: number; state: "on_track" | "at_risk" | "breached" | "met";
  remaining_s: number | null; submitted_at: string | null; filing_status: string; legally_in_force?: boolean; note?: string };
export type RegDraft = { kind: RegKind; title: string; to: string; body: string; sections: { heading: string; text: string }[]; open_fields: string[];
  basis: string[]; verification: { passed: boolean; reason: string | null; checks: string } };
export type RegInputs = { personal_data: "yes" | "no" | "unknown"; noticed_at: string; org_name: string | null; contact_name: string | null;
  contact_email: string | null; contact_phone: string | null; extent: string | null; impact: string | null };
export type Regulatory =
  | { exists: false }
  | { exists: true; status: "proposed" | "approved"; inputs: RegInputs; stale: boolean; notice: string; clocks: RegClock[];
      classification: { cert_in: { applies: RegLevel; types: string[]; basis: string[]; reason: string };
        dpdp: { applies: RegLevel; basis: string[]; reason: string; in_force: boolean; in_force_from: string };
        leading_hypothesis: string | null; open_questions: string[] };
      drafts: Partial<Record<RegKind, RegDraft>>;
      filings: Partial<Record<RegKind, { status: "draft" | "approved" | "not_required" | "submitted"; reference?: string; submitted_at?: string }>>;
      classified_by: string; classified_at: string; approved_by: string | null; approved_at: string | null; approval_note: string | null };
export type RegFirmClock = RegClock & { incident_id: string; title: string };

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export type BenchMetric = { numerator: number; denominator: number; value: number | null; detail: string };
export type BenchSummary = {
  name: string; definition: string; numerator: number; denominator: number; value: number | null;
  cases: number; lower_is_better: boolean;
};
export type BenchCase = {
  case: string; name: string; service_id: string; status: string; seconds: number;
  metrics: Record<string, BenchMetric>; checks: { name: string; passed: boolean; detail: string }[];
  claim_verdicts: Record<string, string>;
};
export type BenchRun = {
  id: string; ts: string; sample_size: number; seconds: number; cases: BenchCase[];
  summary: Record<string, BenchSummary>;
  ablation: { stage: string; measurable: string[]; not_produced: string[] }[];
  limitations: string[];
};
export type BenchRunRow = { id: string; ts: string; status: string; sample_size: number; seconds: number };
export type DemoCase = { id: string; name: string; request: string; service_type: string; fault: { kind: string; task?: string; times?: number; analyzer?: string } | null; files: string[] };

export interface AgentTask {
  id: string; name: string; status: string; attempts: number; max_attempts: number; component: string;
  fallback: string | null; error: string | null; started_at: string | null; finished_at: string | null; summary: string;
}
export interface AgentCard {
  id: string; name: string; role: string; status: string; tasks: AgentTask[]; unavailable: string[];
  log: { seq: number; ts: string; event: string; task_id: string | null; detail: Record<string, unknown> }[];
  validations?: { check: string; result: string; detail: string }[];
}
export interface AgentStatus {
  llm_available: boolean; mode: "llm" | "rules"; model: string | null; provider?: string | null; note: string;
  replay_recordings?: number; requests_today?: number; daily_budget?: number | null;
}
export interface AgentStep {
  seq: number; ts: string; kind: "tool" | "thought" | "finish" | "fallback"; tool: string | null;
  input: Record<string, unknown>; output: Record<string, unknown>; verdict: "accepted" | "rejected" | "info"; reason: string;
}
export interface AgentClaim {
  index: number; text: string; cites: string[]; hypothesis_id?: string | null; label?: string | null;
  verdict: "verified" | "rejected"; reasons: string[];
}
export interface AgentStats {
  steps: number; tool_calls: number; accepted: number; rejected: number; proposals_accepted: number; proposals_rejected: number;
  claims_verified: number; claims_rejected: number; trace_sha256: string; input_tokens?: number; output_tokens?: number; model_calls?: number;
}
export interface AgentRun {
  id: string; incident_id: string; service_id: string | null; mode: string; model: string | null; status: string;
  started_at: string; finished_at: string | null; note: string; stats: AgentStats;
  result: { headline: string; headline_note?: string; claims: AgentClaim[] }; steps: AgentStep[];
}
export interface CaseTouches {
  automatic_approvals: number; human_approvals: number; human_rejections: number; customer_waivers: number; human_touches: number;
  manual_baseline: number; touches_saved: number; action_decisions: number; automation_rate: number | null;
}
export interface ServiceAgent { status: AgentStatus; run: AgentRun | null; touches: CaseTouches; autonomy_mode: "manual" | "tiered" }
export interface PortalCase {
  id: string; service_name: string; request: string; status: string; status_label: string; created_at: string; updated_at: string;
  stages: { name: string; state: "done" | "active" | "waiting_on_you" | "todo" }[];
  needs_from_you: { kind: string; message: string; items: string[]; can_continue_without: boolean } | null;
  protective_steps: { applied: number; in_review: number; total: number };
  headline: string; limitations: string[];
  timing: { state: string; firm_s: number; paused: boolean; customer_wait_s: number; target_report_s: number; first_response_s: number | null };
  report: { available: boolean; version: number | null; generated_at: string | null };
}
export interface EscalationItem {
  service_id: string; incident_id: string; customer: string; service_name: string; status: string; priority: "high" | "medium" | "low";
  reasons: { code: string; text: string }[];
  pending_actions: { id: string; template: string; target: string; risk: string; why_a_person: string }[];
  agent_headline: string; agent_mode: string | null; age_s: number; sla_state: string;
}
export interface ClientRow {
  customer: string; cases: number; open: number; completed: number; waiting_on_customer: number; escalations: number;
  median_firm_time_s: number | null; human_touches_per_case: number; sla_breached: number; last_activity: string;
}
export interface SlaSummary {
  targets: { first_response_s: number; report_s: number }; states: Record<string, number>; cases: number;
  median_first_response_s: number | null; median_report_s: number | null; first_response_met: number; first_response_total: number;
}
export interface Economics {
  assumptions: Record<string, number | string>;
  measured: { cases: number; agent_runs: number; runs_with_model: number; model_calls: number; input_tokens: number; output_tokens: number;
    avg_tokens_per_model_run: number | null; human_touches_per_case: number | null; manual_touches_per_case: number | null; median_time_to_report_s: number | null };
  cost_per_case: { model_cash_cost_free_tier_usd: number; model_cost_at_paid_prices_usd: number | null; human_time_minutes: number; human_time_usd: number;
    total_usd_paid_prices: number; manual_firm_usd: number; saving_pct: number | null };
  throughput: { cases_per_person_per_day: number | null; manual_cases_per_person_per_day: number; multiple: number | null };
  speed: { median_time_to_report_s: number | null; manual_baseline_s: number };
  price_list?: Record<string, { base: number; includes_items: number; per_extra_item: number; turnaround: string }>;
  price_note?: string; currency?: string;
}
export interface AutonomySettings {
  mode: "manual" | "tiered"; modes: string[]; max_auto_per_incident: number; policy_name: string;
  tiers: { tier: number; risk: string; text: string }[]; updated_at: string | null; updated_by: string | null;
}
export interface FirmMetrics {
  autonomy_mode: "manual" | "tiered"; cases: number; cases_completed: number; automatic_approvals: number; human_approvals: number;
  human_rejections: number; customer_waivers: number; human_touches: number; manual_baseline: number; touches_saved: number;
  action_decisions: number; human_touches_per_case: number | null; manual_touches_per_case: number | null; automation_rate: number | null;
  agent_runs: number; agent_runs_with_model: number; claims_verified: number; claims_rejected: number;
  proposals_refused_by_verifier: number; input_tokens: number; output_tokens: number;
}
export interface AgentView { service_id: string; status: string; agents: AgentCard[]; note: string }

export interface SimScenario {
  id: string; name: string; difficulty: "Easy" | "Medium" | "Hard"; request: string; shows: string[]; expect: string; files: string[];
}
export interface SimRun { label: string; service_id: string; incident_id: string; scenario: string; mode: string; status: string; autopilot_steps: string[] }

export interface Lifecycle {
  states: { id: string; label: string }[]; current: string; next: string[];
  resolutions: { id: string; label: string }[];
  containment_backing: { id: string; template: string; target: string; outcome: string }[];
  assignee: string | null; resolution_type: string | null; resolution: string | null; resolved_at: string | null; false_positive: boolean;
}
export interface Note { id: number; author: string; text: string; created_at: string }
export interface TimelineItem { seq: number; ts: string; actor: string; event_type: string; text: string }
export interface RelatedIncident {
  incident_id: string; title: string; status: string; severity: string;
  shared: { kind: string; value: string; evidence_here: string[]; evidence_there: string[] }[];
}
export interface Dashboard {
  by_status: Record<string, number>; severity: Record<string, number>; queue_total: number; false_positives: number;
  queue: { id: string; title: string; status: string; assignee: string | null; updated_at: string; score: number | null; severity: string | null; confidence: string | null }[];
  risk_trend: { incident_id: string; ts: string; score: number; severity: string }[];
  pending_actions: { id: string; incident_id: string; template: string; target: string; proposed_by: string; proposed_at: string }[];
  activity: { service_events: number; services_by_status: Record<string, number> };
  recent: { id: string; title: string; status: string; created_at: string }[];
  system: { name: string; state: string; note: string }[];
}

export interface AuthUser { username: string; display: string; role: "client" | "viewer" | "analyst" | "approver" | "admin"; org: string; disabled?: number; created_at?: string; last_login?: string | null; mfa?: boolean }
export interface SecurityEvent { id: number; ts: string; event: string; username: string | null; ip: string | null; detail: string }

export type Quote = { service_type: string; currency: string; price: number; includes: string; extra_items: number; turnaround: string; note: string };
export type Triage = {
  service: "phishing" | "signin" | "script" | "unclear"; reason: string; evidence_needed: string[];
  source: string; label: string; rules_say: string; note: string; quote: Quote | null;
};
export type Challenges = { source: string; label: string; challenges: { challenge: string; cites: string[] }[]; note: string };
export type IntakeRequest = { id: string; ts: string; link_label: string; name: string; contact: string; kind: string; message: string;
  status: "received" | "accepted" | "declined"; service_id: string | null; decided_by: string | null; decline_reason: string | null; incident_id: string | null };
export type IntakeLink = { id: number; label: string; created_by: string; created: string; enabled: boolean; kind: "intake" | "feed" };

export const api = {
  exposures: (iid: string) => req<ExposureList>(`/incidents/${encodeURIComponent(iid)}/exposures`),
  addExposures: (iid: string, b: { data_type: string; values: string[]; people_affected: number; evidence_id?: string | null }) =>
    req<ExposureAdd>(`/incidents/${encodeURIComponent(iid)}/exposures`, json(b)),
  addExposureFile: (iid: string, file: File, people: number) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("people_affected", String(people));
    return req<ExposureAdd>(`/incidents/${encodeURIComponent(iid)}/exposures/file`, { method: "POST", body: fd });
  },
  exposureFromEvidence: (iid: string, evId: string, people: number) =>
    req<ExposureAdd>(`/incidents/${encodeURIComponent(iid)}/exposures/from-evidence/${encodeURIComponent(evId)}`, json({ people_affected: people })),
  removeExposure: (id: string, reason: string) => req<{ removed: string }>(`/exposures/${encodeURIComponent(id)}`, { ...json({ reason }), method: "DELETE" }),
  checkExposure: (value: string, data_type = "auto") => req<ExposureCheck>("/exposures/check", json({ value, data_type })),
  checkExposureFile: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return req<ExposureCheck>("/exposures/check-file", { method: "POST", body: fd });
  },
  kbStatus: () => req<KbStatus>("/knowledge/status"),
  kbSearch: (q: string, kind?: string, service?: string) => req<{ query: string; results: KbHit[] }>(`/knowledge/search?${new URLSearchParams({ q, k: "6", ...(kind ? { kind } : {}), ...(service ? { service } : {}) })}`),
  kbDocs: () => req<KbDocRow[]>("/knowledge/docs"),
  kbDoc: (id: string) => req<KbDoc>(`/knowledge/docs/${encodeURIComponent(id)}`),
  kbReindex: () => req<KbStatus>("/knowledge/reindex", { method: "POST" }),
  kbPlan: (instruction: string) => req<KbPlan>("/knowledge/plan", json({ instruction })),
  grounding: (serviceId: string) => req<Grounding>(`/services/${encodeURIComponent(serviceId)}/grounding`),
  authConfig: () => req<{ auth_enabled: boolean; signup_enabled: boolean; min_password: number }>("/auth/config"),
  signup: (b: { workspace: string; username: string; display?: string; password: string }) => req<{ user: AuthUser; workspace: string }>("/auth/signup", json(b)),
  me: () => req<{ auth_enabled: boolean; user: AuthUser }>("/auth/me"),
  login: (username: string, password: string, code?: string) => req<{ user: AuthUser }>("/auth/login", json({ username, password, code: code || undefined })),
  mfaSetup: (password: string) => req<{ secret: string; uri: string }>("/auth/mfa/setup", json({ password })),
  mfaEnable: (code: string) => req<{ ok: boolean }>("/auth/mfa/enable", json({ code })),
  mfaDisable: (password: string, code: string) => req<{ ok: boolean }>("/auth/mfa/disable", json({ password, code })),
  createOrg: (b: { org: string; username: string; password: string; display?: string }) => req<{ org: string }>("/admin/orgs", json(b)),
  logout: () => req<{ ok: boolean }>("/auth/logout", { method: "POST" }),
  changePassword: (current: string, next: string) => req<{ ok: boolean; detail: string }>("/auth/password", json({ current, new: next })),
  users: () => req<AuthUser[]>("/admin/users"),
  addUser: (b: { username: string; display?: string; role: string; password: string }) => req<AuthUser>("/admin/users", json(b)),
  patchUser: (u: string, b: { role?: string; disabled?: boolean; reset_mfa?: boolean }) => req<AuthUser>(`/admin/users/${u}`, { ...json(b), method: "PATCH" }),
  securityEvents: () => req<SecurityEvent[]>("/admin/security-events?limit=100"),
  lifecycle: (id: string) => req<Lifecycle>(`/incidents/${id}/lifecycle`),
  changeStatus: (id: string, body: { status: string; actor?: string; reason?: string; resolution_type?: string; resolution?: string }) =>
    req<Incident>(`/incidents/${id}/status`, { ...json(body), method: "PATCH" }),
  assign: (id: string, assignee: string | null) => req<Incident>(`/incidents/${id}/assignee`, { ...json({ assignee, actor: "analyst" }), method: "PATCH" }),
  notes: (id: string) => req<Note[]>(`/incidents/${id}/notes`),
  addNote: (id: string, text: string) => req<Note>(`/incidents/${id}/notes`, json({ text, author: "analyst" })),
  timeline: (id: string) => req<TimelineItem[]>(`/incidents/${id}/timeline`),
  related: (id: string) => req<RelatedIncident[]>(`/incidents/${id}/related`),
  dashboard: () => req<Dashboard>("/dashboard"),
  simScenarios: () => req<{ label: string; scenarios: SimScenario[] }>("/simlab/scenarios"),
  runScenario: (id: string, mode: "guided" | "autopilot") => req<SimRun>(`/simlab/scenarios/${id}/run`, json({ mode })),
  agents: (id: string) => req<AgentView>(`/services/${id}/agents`),
  serviceAgent: (id: string) => req<ServiceAgent>(`/services/${id}/agent`),
  economics: () => req<Economics>("/firm/economics"),
  agentsStatus: () => req<{ model_on: boolean; provider: string; model: string | null }>(`/agents/status`),
  triage: (request: string, files: string[]) => req<Triage>(`/agents/triage`, json({ request, files })),
  explanation: (sid: string) =>
    req<{ source: "ai" | "rule-based"; label: string; text: string; note: string }>(`/services/${sid}/explanation`, { method: "POST" }),
  challenges: (id: string) => req<Challenges>(`/incidents/${id}/reviewer-challenges`, { method: "POST" }),
  pubInfo: (t: string) => req<{ label: string; kinds: string[] }>(`/public/intake/${encodeURIComponent(t)}`),
  pubSubmit: (t: string, b: { name: string; contact: string; kind: string; message: string; website: string }) =>
    req<{ receipt: string }>(`/public/intake/${encodeURIComponent(t)}`, json(b)),
  pubStatus: (t: string, r: string) => req<{ stage: string; text: string }>(`/public/status/${encodeURIComponent(t)}/${encodeURIComponent(r)}`),
  inbox: () => req<IntakeRequest[]>(`/intake`),
  acceptIntake: (id: string, service_type: string) => req<{ service_id: string }>(`/intake/${id}/accept`, json({ service_type })),
  declineIntake: (id: string, reason: string) => req<unknown>(`/intake/${id}/decline`, json({ reason })),
  intakeLinks: () => req<IntakeLink[]>(`/admin/intake-links`),
  newIntakeLink: (label: string, kind: string) => req<{ id: number; token: string; label: string; kind: string }>(`/admin/intake-links`, json({ label, kind })),
  offIntakeLink: (id: number) => req<unknown>(`/admin/intake-links/${id}/disable`, { method: "POST" }),
  waivers: () => req<{ service_id: string; customer: string; service_name: string; status: string; waived_by: string; waived_at: string; reason: string; disclosed: string[] }[]>("/firm/waivers"),
  simulateDay: () => req<DayResult>("/firm/simulate-day", { method: "POST" }),
  weekly: (customer: string, days = 7) => req<WeeklyReport>(`/firm/clients/${encodeURIComponent(customer)}/weekly?days=${days}`),
  portalWeekly: (c?: string, days = 7) => req<WeeklyReport>(`/portal/weekly?days=${days}${c ? `&customer=${encodeURIComponent(c)}` : ""}`),
  escalations: () => req<EscalationItem[]>("/firm/escalations"),
  firmClients: () => req<ClientRow[]>("/firm/clients"),
  firmSla: () => req<SlaSummary>("/firm/sla"),
  portalCases: (c?: string) => req<PortalCase[]>(`/portal/cases${c ? `?customer=${encodeURIComponent(c)}` : ""}`),
  portalCase: (id: string, c?: string) => req<PortalCase>(`/portal/cases/${id}${c ? `?customer=${encodeURIComponent(c)}` : ""}`),
  portalCreate: (b: { service_type: string; request: string }, c?: string) =>
    req<PortalCase>(`/portal/cases${c ? `?customer=${encodeURIComponent(c)}` : ""}`, json(b)),
  portalUpload: (id: string, files: File[], c?: string) => {
    const fd = new FormData();
    files.forEach((f) => fd.append("files", f));
    return req<{ results: { filename: string; outcome: string; reason?: string }[]; case: PortalCase }>(
      `/portal/cases/${id}/evidence${c ? `?customer=${encodeURIComponent(c)}` : ""}`, { method: "POST", body: fd });
  },
  portalContinue: (id: string, reason: string, c?: string) =>
    req<PortalCase>(`/portal/cases/${id}/continue${c ? `?customer=${encodeURIComponent(c)}` : ""}`, json({ reason })),
  autonomy: () => req<AutonomySettings>("/firm/autonomy"),
  setAutonomy: (mode: string) => req<AutonomySettings>("/admin/autonomy", { ...json({ mode }), method: "PUT" }),
  firmMetrics: () => req<FirmMetrics>("/firm/metrics"),
  regulatory: (id: string) => req<Regulatory>(`/incidents/${id}/regulatory`),
  regClassify: (id: string, body: Partial<RegInputs> & { actor?: string }) => req<Regulatory>(`/incidents/${id}/regulatory/classify`, json(body)),
  regApprove: (id: string, body: { approver: string; note: string; file: RegKind[] }) => req<Regulatory>(`/incidents/${id}/regulatory/approve`, json(body)),
  regSubmitted: (id: string, kind: RegKind, body: { approver: string; reference: string; note?: string; acknowledge_open_fields?: boolean }) =>
    req<Regulatory>(`/incidents/${id}/regulatory/filings/${kind}/submitted`, json(body)),
  regPackUrl: (id: string) => `/api/incidents/${id}/regulatory/pack`,
  regClocks: () => req<RegFirmClock[]>(`/regulatory/clocks`),
  runAgent: (incidentId: string) => req<AgentRun>(`/incidents/${incidentId}/agent/run`, { method: "POST" }),
  benchLatest: () => req<BenchRun | null>("/evaluation/latest"),
  benchRuns: () => req<BenchRunRow[]>("/evaluation/runs"),
  benchRun: (id: string) => req<BenchRun>(`/evaluation/runs/${id}`),
  runBenchmark: () => req<BenchRun>("/evaluation/run", { method: "POST" }),
  demoCases: () => req<DemoCase[]>("/demo/cases"),
  demoFile: async (cid: string, name: string) => {
    const r = await fetch(`/api/demo/cases/${cid}/files/${encodeURIComponent(name)}`, { credentials: "same-origin" });
    if (!r.ok) throw new Error(`Could not load ${name}`);
    return r.text();
  },
  catalogue: () => req<CatalogueItem[]>("/catalogue"),
  services: () => req<ServiceSummary[]>("/services"),
  service: (id: string) => req<Service>(`/services/${id}`),
  createService: (body: {
    service_type: string;
    customer: string;
    request: string;
    incident_date?: string;
    affected_asset?: string;
    context?: string;
    business_impact?: string;
    simulate_failure?: { kind: string; task?: string; times?: number; analyzer?: string };
  }) => req<Service>("/services", json(body)),
  submitIndicator: (id: string, value: string) =>
    req<{ evidence_id: string; value: string; outcome: string }>(`/services/${id}/indicator`, json({ value })),
  advanceService: (id: string) => req<Service>(`/services/${id}/advance`, { method: "POST" }),
  continueWithout: (id: string, body: { actor: string; reason: string }) =>
    req<Service>(`/services/${id}/continue-without-evidence`, json(body)),
  completion: (id: string) => req<Completion>(`/services/${id}/complete`, { method: "POST" }),
  reports: (id: string) => req<ReportVersion[]>(`/services/${id}/reports`),
  newReport: (id: string) => req<{ version: number }>(`/services/${id}/report`, { method: "POST" }),
  history: (id: string) => req<HistoryItem[]>(`/services/${id}/history`),
  historyVersion: (id: string, v: number) => req<HistoryDetail>(`/services/${id}/history/${v}`),
  stats: () => req<Stats>("/stats"),
  activity: (limit = 12) => req<AuditEvent[]>(`/activity?limit=${limit}`),
  incidents: () => req<Incident[]>("/incidents"),
  incident: (id: string) => req<Incident>(`/incidents/${id}`),
  createIncident: (body: Partial<Incident>) => req<Incident>("/incidents", json(body)),
  setStatus: (id: string, status: string) =>
    req<Incident>(`/incidents/${id}/status`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    }),
  evidence: (id: string) => req<Evidence[]>(`/incidents/${id}/evidence`),
  quarantine: (id: string) => req<QuarantineItem[]>(`/incidents/${id}/quarantine`),
  upload: (id: string, files: File[]) => {
    const fd = new FormData();
    files.forEach((f) => fd.append("files", f));
    return req<{ results: UploadResult[] }>(`/incidents/${id}/evidence`, { method: "POST", body: fd });
  },
  verifyEvidence: (id: string) =>
    req<IntegrityCheck>(`/incidents/${id}/evidence/verify`, { method: "POST" }),
  analyze: (id: string) => req<AnalysisSummary>(`/incidents/${id}/analyze`, { method: "POST" }),
  findings: (id: string) => req<Finding[]>(`/incidents/${id}/findings`),
  correlations: (id: string) => req<Correlation[]>(`/incidents/${id}/correlations`),
  observations: (id: string) => req<Observation[]>(`/incidents/${id}/observations`),
  reason: (id: string) => req<{ version: number }>(`/incidents/${id}/reason`, { method: "POST" }),
  reasoning: (id: string) => req<ReasoningRun>(`/incidents/${id}/reasoning`),
  aiBriefStatus: (id: string) => req<{ available: boolean }>(`/incidents/${id}/ai-brief/status`),
  aiBrief: (id: string) =>
    req<{ source: "ai" | "rule-based"; label: string; text: string; note: string }>(`/incidents/${id}/ai-brief`, { method: "POST" }),
  claims: (id: string) => req<Claim[]>(`/incidents/${id}/claims`),
  postClaim: (id: string, text: string) => req<Claim>(`/incidents/${id}/claims`, json({ text })),
  templates: (id: string) => req<ActionTemplate[]>(`/incidents/${id}/response/templates`),
  actions: (id: string) => req<ResponseAction[]>(`/incidents/${id}/actions`),
  propose: (id: string, b: { template: string; target: string; rationale: string; proposed_by: string }) =>
    req<ResponseAction>(`/incidents/${id}/actions`, json(b)),
  actionStep: (id: string, aid: string, step: string, body: Record<string, string> = {}) =>
    req<ResponseAction>(`/incidents/${id}/actions/${aid}/${step}`, json(body)),
  proof: (id: string, aid: string) => req<Proof>(`/incidents/${id}/actions/${aid}/proof`),
  checklist: (id: string) => req<Checklist>(`/incidents/${id}/response/checklist`),
  sandbox: (id: string) => req<SandboxEntry[]>(`/incidents/${id}/sandbox`),
  replay: (id: string) => req<Replay>(`/incidents/${id}/replay`),
  manifest: (id: string) => req<Manifest>(`/incidents/${id}/evidence/manifest`),
  analysisRuns: (id: string) => req<AnalysisRun[]>(`/incidents/${id}/analysis-runs`),
  graph: (id: string) =>
    req<{ version: number; stale: boolean; nodes: GraphNode[]; edges: GraphEdge[] }>(`/incidents/${id}/graph`),
  review: (id: string) => req<QAState>(`/incidents/${id}/review`),
  runReview: (id: string) => req<QARun>(`/incidents/${id}/review`, { method: "POST" }),
  acknowledge: (id: string, b: { target: string; kind: string; note: string; actor: string }) =>
    req<unknown>(`/incidents/${id}/review/acknowledge`, json(b)),
  reviseClaim: (id: string, cid: string, text?: string) =>
    req<{ claim: Claim; reasoning_version: number }>(`/incidents/${id}/claims/${cid}/revise`, json({ text: text || null })),
  audit: (id: string) => req<AuditEvent[]>(`/incidents/${id}/audit`),
  verifyAudit: (id: string) => req<ChainCheck>(`/incidents/${id}/audit/verify`),
};
