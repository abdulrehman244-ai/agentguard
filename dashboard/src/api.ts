export const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";
const TOKEN_STORAGE_KEY = "agentguard_session_token";

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface ScenarioPreset {
  id: string;
  title: string;
  description: string;
  expected_verdict: "ALLOWED" | "BLOCKED";
  expected_reason: string;
  untrusted_input: string;
  subject_agent: string;
  allowed_tools: string[];
  resource_scopes: Record<string, string[]>;
  max_steps: number;
  ttl_seconds: number;
  expired: boolean;
  planned_tool: string;
  planned_args: Record<string, unknown>;
  simulate_compromised_worker: boolean;
}

export interface CapabilityToken {
  token_id: string;
  issuer: string;
  subject_agent: string;
  allowed_tools: string[];
  resource_scopes: Record<string, string[]>;
  max_steps: number;
  steps_used: number;
  issued_at: string;
  expires_at: string;
  parent_token_id: string | null;
  algorithm: "ed25519" | "hmac-sha256";
  signature: string;
}

export interface QuarantineResult {
  backend: "heuristic" | "live_llm";
  schema_name: string;
  extracted_data: Record<string, unknown>;
  stripped_segments: string[];
  injection_detected: boolean;
  sanitized_text: string;
  latency_ms: number;
}

export interface VerificationResult {
  allowed: boolean;
  reason: string;
  latency_ms: number;
  token_id: string | null;
  requested_tool: string | null;
  requested_resource: string | null;
}

export interface DLPFinding {
  rule_id: string;
  category: string;
  severity: string;
  masked_sample: string;
}

export interface DLPScanResult {
  blocked: boolean;
  findings: DLPFinding[];
  redacted_preview: string;
}

export interface AuditEvent {
  event_id: string;
  trace_id: string;
  timestamp: string;
  scenario_id: string | null;
  subject_agent: string;
  token_id: string | null;
  parent_token_id: string | null;
  requested_tool: string;
  requested_resource: string | null;
  verdict: "ALLOWED" | "BLOCKED";
  reason: string;
  injection_detected: boolean;
  stripped_segments: string[];
  dlp_findings: string[];
  quarantine_ms: number;
  token_verify_ms: number;
  tool_exec_ms: number;
  total_ms: number;
  tool_output_preview: string | null;
  prev_hash: string;
  event_hash: string;
}

export interface ExecutionResult {
  trace_id: string;
  scenario_id: string | null;
  verdict: "ALLOWED" | "BLOCKED";
  reason: string;
  quarantine: QuarantineResult;
  verification: VerificationResult;
  dlp: DLPScanResult;
  planned_tool: string;
  planned_args: Record<string, unknown>;
  requested_resource: string | null;
  tool_executed: boolean;
  tool_result: Record<string, unknown> | null;
  token_snapshot: CapabilityToken | null;
  latency_breakdown: {
    quarantine_ms: number;
    token_verify_ms: number;
    tool_exec_ms: number;
    total_ms: number;
  };
  audit_event: AuditEvent;
}

export interface MetricsSummary {
  total_runs: number;
  allowed_count: number;
  blocked_count: number;
  block_rate: number;
  injections_detected: number;
  dlp_blocks: number;
  avg_quarantine_ms: number;
  avg_token_verify_ms: number;
  avg_tool_exec_ms: number;
  avg_total_ms: number;
  p95_overhead_ms: number;
  chain_valid: boolean;
  chain_head_hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checked_events: number;
  broken_index: number | null;
  head_hash: string;
  reason: string;
}

export interface HealthStatus {
  status: string;
  version: string;
  algorithm: string;
  registered_tools: string[];
  audit_chain_valid: boolean;
}

export interface TokenHistoryItem extends CapabilityToken {
  status: "ACTIVE" | "EXPIRED" | "REVOKED" | "EXHAUSTED";
}

export interface AgentRecentEvent {
  trace_id: string;
  tool: string;
  resource: string | null;
  verdict: "ALLOWED" | "BLOCKED";
  reason: string;
  timestamp: string;
  total_ms: number;
}

export interface ObservedAgent {
  agent_id: string;
  status: "ACTIVE" | "IDLE" | "REVOKED";
  assigned_tools: string[];
  resource_scopes: Record<string, string[]>;
  token_count: number;
  active_tokens: number;
  revoked_tokens: number;
  total_calls: number;
  allowed_calls: number;
  blocked_calls: number;
  last_seen: string | null;
  last_verdict: "ALLOWED" | "BLOCKED" | null;
  last_reason: string | null;
  recent_events: AgentRecentEvent[];
}

export interface AgentsResponse {
  count: number;
  active_count: number;
  registered_tools: string[];
  agents: ObservedAgent[];
}

export interface RevokeTokenResponse {
  revoked: boolean;
  token_id: string;
  total_revoked: number;
  revoked_tokens: string[];
}

export interface SandboxSnapshot {
  sent_emails: Array<{
    email_id: string;
    to: string;
    subject: string;
    body: string;
    trace_id: string | null;
    sent_at: string;
    simulated: boolean;
  }>;
  protected_customers: Array<{
    customer_id: string;
    order_count: number;
    total_value_usd: number;
    tier: string;
  }>;
  tickets: Array<{
    ticket_id: string;
    customer_id: string;
    subject: string;
    body: string;
    poisoned: boolean;
  }>;
}

export interface SecuritySuiteResponse {
  total: number;
  passed: number;
  failed: number;
  all_passed: boolean;
  assertions: Array<{
    id: string;
    name: string;
    category: string;
    passed: boolean;
    expected: string;
    actual: string;
    latency_ms: number;
  }>;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY) || sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null, remember = true): void {
  if (token) {
    if (remember) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } else {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (typeof errBody.detail === "string") {
        detail = errBody.detail;
      } else if (Array.isArray(errBody.detail) && errBody.detail[0]?.msg) {
        detail = errBody.detail[0].msg;
      }
    } catch {
      // keep fallback detail
    }
    if (
      res.status === 401 &&
      typeof window !== "undefined" &&
      !path.startsWith("/api/auth/login") &&
      !path.startsWith("/api/auth/signup")
    ) {
      window.dispatchEvent(new CustomEvent("agentguard:unauthorized", { detail }));
    }
    throw new ApiError(detail, res.status);
  }

  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

export const api = {
  login: (email: string, password: string) =>
    request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  signup: (payload: { name: string; email: string; password: string; role: string }) =>
    request<AuthResponse>("/api/auth/signup", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  me: () => request<UserProfile>("/api/auth/me"),

  logout: () =>
    request<{ status: string }>("/api/auth/logout", {
      method: "POST",
    }),

  health: () => request<HealthStatus>("/health"),

  presets: () => request<{ presets: ScenarioPreset[] }>("/api/presets"),

  tokens: () =>
    request<{ count: number; revoked_count: number; tokens: TokenHistoryItem[] }>("/api/tokens"),

  agents: () => request<AgentsResponse>("/api/agents"),

  simulate: (payload: Record<string, unknown>) =>
    request<ExecutionResult>("/api/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  mintToken: (payload: {
    subject_agent: string;
    allowed_tools: string[];
    resource_scopes: Record<string, string[]>;
    max_steps: number;
    ttl_seconds: number;
  }) =>
    request<CapabilityToken>("/api/tokens/mint", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  attenuateToken: (payload: {
    parent_token: CapabilityToken;
    subject_agent?: string;
    allowed_tools?: string[];
    resource_scopes?: Record<string, string[]>;
    max_steps?: number;
    ttl_seconds?: number;
  }) =>
    request<CapabilityToken>("/api/tokens/attenuate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  verifyToken: (payload: {
    token: Record<string, unknown>;
    requested_tool: string;
    requested_resource?: string | null;
    consume_step?: boolean;
  }) =>
    request<VerificationResult>("/api/tokens/verify", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  revokeToken: (tokenId: string) =>
    request<RevokeTokenResponse>("/api/tokens/revoke", {
      method: "POST",
      body: JSON.stringify({ token_id: tokenId }),
    }),

  audit: (params?: { verdict?: string; tool?: string }) => {
    const q = new URLSearchParams();
    if (params?.verdict && params.verdict !== "ALL") q.set("verdict", params.verdict);
    if (params?.tool && params.tool !== "ALL") q.set("tool", params.tool);
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return request<{ count: number; events: AuditEvent[] }>(`/api/audit${suffix}`);
  },

  verifyAuditChain: () => request<AuditChainVerification>("/api/audit/verify"),

  traceDetail: (traceId: string) => request<ExecutionResult>(`/api/audit/${traceId}`),

  exportAuditJsonl: () => request<string>("/api/audit/export"),

  metrics: () => request<MetricsSummary>("/api/metrics"),

  sandbox: () => request<SandboxSnapshot>("/api/sandbox"),

  runSecuritySuite: () =>
    request<SecuritySuiteResponse>("/api/tests/run", {
      method: "POST",
    }),
};
