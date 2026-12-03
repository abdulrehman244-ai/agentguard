import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertOctagon,
  Bot,
  Clock,
  Eye,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  AgentsResponse,
  api,
  ExecutionResult,
  ObservedAgent,
  TokenHistoryItem,
} from "../api";
import { ConfirmDialog, EmptyState, ToastVariant } from "./ui";

interface AgentMonitorViewProps {
  refreshSignal: number;
  onNavigate: (tab: "playground" | "tokens") => void;
  onTraceSelect: (trace: ExecutionResult) => void;
  onDataMutated: () => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

function formatTtlRemaining(expiresAt: string, status: TokenHistoryItem["status"]): string {
  if (status === "REVOKED") return "Revoked";
  if (status === "EXPIRED") return "Expired";
  const diffSec = Math.floor((Date.parse(expiresAt) - Date.now()) / 1000);
  if (Number.isNaN(diffSec)) return "—";
  if (diffSec <= 0) return "Expired";
  if (diffSec >= 3600) return `${Math.floor(diffSec / 3600)}h ${Math.floor((diffSec % 3600) / 60)}m`;
  if (diffSec >= 60) return `${Math.floor(diffSec / 60)}m ${diffSec % 60}s`;
  return `${diffSec}s`;
}

export const AgentMonitorView: React.FC<AgentMonitorViewProps> = ({
  refreshSignal,
  onNavigate,
  onTraceSelect,
  onDataMutated,
  notify,
}) => {
  const [data, setData] = useState<AgentsResponse | null>(null);
  const [tokens, setTokens] = useState<TokenHistoryItem[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [pendingRevokeId, setPendingRevokeId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAgents = useCallback(async () => {
    setLoading(true);
    try {
      const [resp, tokResp] = await Promise.all([api.agents(), api.tokens()]);
      setData(resp);
      setTokens(tokResp.tokens);
      setSelectedAgentId((prev) =>
        prev && resp.agents.some((a) => a.agent_id === prev)
          ? prev
          : resp.agents[0]?.agent_id ?? null
      );
    } catch (err) {
      notify(
        "Failed to load agent monitor",
        "error",
        err instanceof Error ? err.message : "Backend error"
      );
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadAgents();
  }, [loadAgents, refreshSignal]);

  const agents = data?.agents ?? [];
  const tools = data?.registered_tools ?? ["query_orders", "read_ticket", "send_email"];
  const selectedAgent: ObservedAgent | null =
    agents.find((a) => a.agent_id === selectedAgentId) ?? agents[0] ?? null;

  const selectedAgentTokens = useMemo(() => {
    if (!selectedAgent) return [];
    return tokens.filter((t) => t.subject_agent === selectedAgent.agent_id);
  }, [tokens, selectedAgent]);

  const handleOpenTrace = async (traceId: string) => {
    try {
      const detail = await api.traceDetail(traceId);
      onTraceSelect(detail);
    } catch {
      notify("Trace details unavailable", "warning", "Run a fresh simulation to inspect full trace.");
    }
  };

  const executeRevoke = async (tokenId: string) => {
    setPendingRevokeId(null);
    try {
      const res = await api.revokeToken(tokenId);
      onDataMutated();
      await loadAgents();
      notify(
        "Agent Token Revoked",
        "warning",
        `${res.token_id} and any derived child tokens were invalidated via kill-switch.`
      );
    } catch (err) {
      notify(
        "Token revocation failed",
        "error",
        err instanceof Error ? err.message : "Could not revoke token."
      );
    }
  };

  // Interactive SVG Graph layout coordinates
  const graphAgents = agents.slice(0, 6);
  const svgHeight = Math.max(240, Math.max(graphAgents.length, tools.length) * 68 + 40);
  const agentY = (i: number) =>
    graphAgents.length === 1
      ? svgHeight / 2
      : 48 + (i * (svgHeight - 96)) / Math.max(1, graphAgents.length - 1);
  const toolY = (i: number) =>
    tools.length === 1
      ? svgHeight / 2
      : 54 + (i * (svgHeight - 108)) / Math.max(1, tools.length - 1);

  const statusPill = (status: ObservedAgent["status"] | TokenHistoryItem["status"]) => {
    if (status === "ACTIVE")
      return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30";
    if (status === "REVOKED")
      return "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30";
    if (status === "EXPIRED" || status === "EXHAUSTED")
      return "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30";
    return "bg-slate-200/70 dark:bg-slate-700/40 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-600";
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Agent Monitor
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Live topology of observed worker agents, granted capability scopes, token TTL status,
            and kill-switch revocation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate("tokens")}
            className="h-9 px-3 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08] hover:border-cyan-500/45 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
          >
            <KeyRound className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
            Token Studio
          </button>
          <button
            type="button"
            onClick={loadAgents}
            disabled={loading}
            className="h-9 px-3 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08] hover:border-cyan-500/45 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh Topology
          </button>
        </div>
      </div>

      {agents.length === 0 ? (
        <div className="ag-glass-panel p-8">
          <EmptyState
            icon={<Bot className="w-5 h-5" />}
            title="No agents observed in this session yet"
            description="Agent Monitor tracks real agents that have minted Ed25519 capability tokens or executed calls through AgentGuardProxy. Run a simulation or mint a token to populate the live agent-to-tool graph."
            action={
              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  onClick={() => onNavigate("playground")}
                  className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold transition-colors"
                >
                  Open Attack Playground
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("tokens")}
                  className="h-9 px-4 rounded-lg bg-slate-100 dark:bg-white/[0.06] hover:bg-slate-200 dark:hover:bg-white/[0.1] border border-slate-200 dark:border-white/[0.08] text-slate-700 dark:text-slate-200 text-xs font-medium transition-colors"
                >
                  Mint Token in Studio
                </button>
              </div>
            }
          />
        </div>
      ) : (
        <>
          {/* Interactive Node-Based Agent -> Proxy -> Tool Topology Graph */}
          <div className="ag-glass-panel p-6">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Agent-to-Tool Capability Graph
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Click any agent node to inspect its assigned capabilities, resource targets, token
                  TTL, and revocation controls
                </p>
              </div>
              <div className="flex items-center gap-4 text-[11px] font-mono text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-0.5 bg-cyan-500 inline-block" /> Authorized Capability
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-0.5 bg-red-500 inline-block" /> Revoked / Denied
                </span>
              </div>
            </div>

            <div className="overflow-x-auto ag-glass-subpanel p-3">
              <svg
                viewBox={`0 0 860 ${svgHeight}`}
                className="w-full min-w-[680px] h-auto"
                role="img"
                aria-label="Interactive Agent-to-Tool capability topology"
              >
                {/* Edges: Agent -> Proxy Gateway */}
                {graphAgents.map((ag, i) => {
                  const y1 = agentY(i);
                  const yMid = svgHeight / 2;
                  const isSel = selectedAgent?.agent_id === ag.agent_id;
                  const stroke =
                    ag.status === "REVOKED"
                      ? "#EF4444"
                      : isSel
                        ? "#06B6D4"
                        : "#64748B";
                  return (
                    <path
                      key={`edge-ag-${ag.agent_id}`}
                      d={`M 230 ${y1} C 310 ${y1}, 310 ${yMid}, 370 ${yMid}`}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={isSel ? 2.5 : 1.5}
                      strokeDasharray={ag.status === "REVOKED" ? "5 4" : undefined}
                      opacity={isSel ? 0.95 : 0.45}
                    />
                  );
                })}

                {/* Edges: Proxy Gateway -> Authorized Tools for Selected Agent */}
                {tools.map((tool, j) => {
                  const yMid = svgHeight / 2;
                  const y2 = toolY(j);
                  const authorized = selectedAgent?.assigned_tools.includes(tool) ?? false;
                  const revoked = selectedAgent?.status === "REVOKED";
                  return (
                    <path
                      key={`edge-tool-${tool}`}
                      d={`M 490 ${yMid} C 550 ${yMid}, 550 ${y2}, 630 ${y2}`}
                      fill="none"
                      stroke={revoked ? "#EF4444" : authorized ? "#10B981" : "#475569"}
                      strokeWidth={authorized ? 2.5 : 1.25}
                      strokeDasharray={!authorized || revoked ? "4 4" : undefined}
                      opacity={authorized ? 0.9 : 0.25}
                    />
                  );
                })}

                {/* Left Nodes: Observed Agents */}
                {graphAgents.map((ag, i) => {
                  const y = agentY(i);
                  const isSel = selectedAgent?.agent_id === ag.agent_id;
                  return (
                    <g
                      key={ag.agent_id}
                      onClick={() => setSelectedAgentId(ag.agent_id)}
                      className="cursor-pointer"
                    >
                      <rect
                        x={20}
                        y={y - 22}
                        width={210}
                        height={44}
                        rx={10}
                        className={
                          isSel
                            ? "fill-cyan-50 dark:fill-[#142338] stroke-cyan-500"
                            : "fill-white dark:fill-[#111827] stroke-slate-300 dark:stroke-[#243044]"
                        }
                        strokeWidth={isSel ? 2 : 1.2}
                      />
                      <circle
                        cx={38}
                        cy={y}
                        r={4.5}
                        fill={
                          ag.status === "ACTIVE"
                            ? "#10B981"
                            : ag.status === "REVOKED"
                              ? "#EF4444"
                              : "#94A3B8"
                        }
                      />
                      <text
                        x={52}
                        y={y - 3}
                        className="fill-slate-900 dark:fill-slate-100 text-[11px] font-mono font-semibold"
                      >
                        {ag.agent_id.length > 22 ? `${ag.agent_id.slice(0, 21)}…` : ag.agent_id}
                      </text>
                      <text
                        x={52}
                        y={y + 12}
                        className="fill-slate-500 text-[10px] font-mono"
                      >
                        {ag.total_calls} calls · {ag.blocked_calls} blocked
                      </text>
                    </g>
                  );
                })}

                {/* Center Node: AgentGuard Proxy */}
                <g>
                  <rect
                    x={370}
                    y={svgHeight / 2 - 34}
                    width={120}
                    height={68}
                    rx={12}
                    className="fill-white dark:fill-[#111827] stroke-cyan-500"
                    strokeWidth={1.8}
                  />
                  <text
                    x={430}
                    y={svgHeight / 2 - 6}
                    textAnchor="middle"
                    className="fill-cyan-700 dark:fill-cyan-400 text-[11px] font-mono font-bold"
                  >
                    AgentGuard
                  </text>
                  <text
                    x={430}
                    y={svgHeight / 2 + 10}
                    textAnchor="middle"
                    className="fill-slate-500 text-[10px] font-mono"
                  >
                    Ed25519 + DLP
                  </text>
                </g>

                {/* Right Nodes: Registered Sandbox Tools */}
                {tools.map((tool, j) => {
                  const y = toolY(j);
                  const authorized = selectedAgent?.assigned_tools.includes(tool) ?? false;
                  const scopes = selectedAgent?.resource_scopes[tool] ?? [];
                  return (
                    <g key={tool}>
                      <rect
                        x={630}
                        y={y - 20}
                        width={210}
                        height={40}
                        rx={10}
                        className={
                          authorized
                            ? "fill-emerald-50/70 dark:fill-[#0F2422] stroke-emerald-500/70"
                            : "fill-white dark:fill-[#111827] stroke-slate-300 dark:stroke-[#243044]"
                        }
                        strokeWidth={authorized ? 1.6 : 1}
                      />
                      <text
                        x={648}
                        y={y - 2}
                        className="fill-slate-900 dark:fill-slate-100 text-[11px] font-mono font-semibold"
                      >
                        {tool}
                      </text>
                      <text
                        x={648}
                        y={y + 12}
                        className="fill-slate-500 text-[10px] font-mono"
                      >
                        {authorized
                          ? scopes.length > 0
                            ? `Scope: ${scopes.join(", ").slice(0, 22)}`
                            : "Authorized for selected agent"
                          : "Not granted"}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          {/* Agents Directory + Selected Agent Details */}
          <div className="grid lg:grid-cols-12 gap-6">
            {/* Directory List (4 cols) */}
            <div className="lg:col-span-4 ag-glass-panel overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200/80 dark:border-white/[0.07] text-xs font-semibold uppercase tracking-wider text-slate-500">
                Observed Agents ({agents.length})
              </div>
              <div className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                {agents.map((ag) => {
                  const isSel = selectedAgent?.agent_id === ag.agent_id;
                  return (
                    <button
                      key={ag.agent_id}
                      type="button"
                      onClick={() => setSelectedAgentId(ag.agent_id)}
                      className={`w-full px-5 py-3.5 text-left flex items-center justify-between gap-3 transition-colors ${
                        isSel
                          ? "bg-cyan-50/70 dark:bg-cyan-500/10"
                          : "hover:bg-slate-50/80 dark:hover:bg-white/[0.03]"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-mono font-semibold text-slate-900 dark:text-white truncate">
                          {ag.agent_id}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                          {ag.active_tokens}/{ag.token_count} active · {ag.total_calls} call(s)
                        </div>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold shrink-0 ${statusPill(
                          ag.status
                        )}`}
                      >
                        {ag.status}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Selected Agent Capability, Tokens & Activity Inspector (8 cols) */}
            {selectedAgent && (
              <div className="lg:col-span-8 ag-glass-panel p-6 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/25 flex items-center justify-center text-cyan-600 dark:text-cyan-400">
                      <Shield className="w-5 h-5" />
                    </div>
                    <div>
                      <h3 className="text-base font-semibold font-mono text-slate-900 dark:text-white">
                        {selectedAgent.agent_id}
                      </h3>
                      <div className="text-xs text-slate-500 font-mono">
                        {selectedAgent.allowed_calls} allowed · {selectedAgent.blocked_calls}{" "}
                        blocked · {selectedAgent.active_tokens} active token(s)
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2.5 py-1 rounded border text-xs font-mono font-semibold ${statusPill(
                      selectedAgent.status
                    )}`}
                  >
                    {selectedAgent.status}
                  </span>
                </div>

                {/* Assigned Tools & Resource Scopes */}
                <div className="grid sm:grid-cols-2 gap-4">
                  <div className="p-4 ag-glass-subpanel">
                    <div className="text-[11px] font-mono uppercase text-slate-500 mb-2 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
                      Assigned Tool Scopes
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {selectedAgent.assigned_tools.length > 0 ? (
                        selectedAgent.assigned_tools.map((t) => (
                          <span
                            key={t}
                            className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-emerald-700 dark:text-emerald-400 text-[11px] font-mono"
                          >
                            {t}
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-slate-500 font-mono">None</span>
                      )}
                    </div>
                  </div>

                  <div className="p-4 ag-glass-subpanel">
                    <div className="text-[11px] font-mono uppercase text-slate-500 mb-2 flex items-center gap-1.5">
                      <KeyRound className="w-3.5 h-3.5 text-teal-600 dark:text-teal-400" />
                      Resource Targets
                    </div>
                    {Object.keys(selectedAgent.resource_scopes).length > 0 ? (
                      <div className="space-y-1 text-[11px] font-mono">
                        {Object.entries(selectedAgent.resource_scopes).map(([tool, vals]) => (
                          <div key={tool} className="truncate">
                            <span className="text-slate-500">{tool}:</span>{" "}
                            <span className="text-slate-800 dark:text-slate-200">
                              {vals.join(", ")}
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <span className="text-xs text-slate-500 font-mono">Unscoped</span>
                    )}
                  </div>
                </div>

                {/* Issued Capability Tokens & Direct Revocation Controls */}
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2.5 flex items-center justify-between">
                    <span>Issued Capability Tokens ({selectedAgentTokens.length})</span>
                    <span className="text-[10px] font-mono font-normal">
                      TTL · Step Budget · Kill-Switch
                    </span>
                  </div>
                  {selectedAgentTokens.length === 0 ? (
                    <div className="p-3.5 ag-glass-subpanel text-xs font-mono text-slate-500 text-center">
                      No capability tokens recorded for this agent yet.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-white/[0.05] rounded-xl border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                      {selectedAgentTokens.slice(0, 6).map((tok) => (
                        <div
                          key={tok.token_id}
                          className="px-4 py-2.5 bg-slate-50/50 dark:bg-[#080C15]/60 flex flex-wrap items-center justify-between gap-2 text-xs font-mono"
                        >
                          <div className="min-w-0">
                            <div className="text-cyan-700 dark:text-cyan-400 font-semibold">
                              {tok.token_id}
                            </div>
                            <div className="text-[10px] text-slate-500 flex items-center gap-2 mt-0.5">
                              <span>{tok.algorithm.toUpperCase()}</span>
                              <span>·</span>
                              <span>
                                steps {tok.steps_used}/{tok.max_steps}
                              </span>
                              <span>·</span>
                              <span className="inline-flex items-center gap-1">
                                <Clock className="w-3 h-3" />
                                {formatTtlRemaining(tok.expires_at, tok.status)}
                              </span>
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${statusPill(
                                tok.status
                              )}`}
                            >
                              {tok.status}
                            </span>
                            {tok.status !== "REVOKED" && (
                              <button
                                type="button"
                                onClick={() => setPendingRevokeId(tok.token_id)}
                                className="h-7 px-2.5 rounded-md bg-red-50 dark:bg-red-500/10 hover:bg-red-100 dark:hover:bg-red-500/20 border border-red-200 dark:border-red-500/35 text-red-700 dark:text-red-300 text-[11px] inline-flex items-center gap-1 transition-colors"
                              >
                                <AlertOctagon className="w-3 h-3" />
                                Revoke
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Recent Activity for This Agent */}
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2.5">
                    Recent Agent Activity
                  </div>
                  {selectedAgent.recent_events.length === 0 ? (
                    <div className="p-4 ag-glass-subpanel border-dashed text-xs font-mono text-slate-500 text-center">
                      Token issued — no tool calls executed by this agent yet.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-white/[0.05] rounded-xl border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                      {selectedAgent.recent_events.map((ev) => (
                        <button
                          key={ev.trace_id}
                          type="button"
                          onClick={() => handleOpenTrace(ev.trace_id)}
                          className="w-full px-4 py-2.5 hover:bg-slate-50/80 dark:hover:bg-white/[0.03] flex items-center justify-between gap-3 text-xs font-mono text-left transition-colors"
                        >
                          <span className="inline-flex items-center gap-2 min-w-0">
                            {ev.verdict === "ALLOWED" ? (
                              <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                            ) : (
                              <ShieldAlert className="w-3.5 h-3.5 text-red-500 shrink-0" />
                            )}
                            <span className="text-slate-900 dark:text-white">{ev.tool}</span>
                            <span className="text-slate-400 truncate">
                              ({ev.resource || "default"})
                            </span>
                          </span>
                          <span className="inline-flex items-center gap-2 shrink-0">
                            <span
                              className={
                                ev.verdict === "ALLOWED"
                                  ? "text-emerald-700 dark:text-emerald-400"
                                  : "text-red-600 dark:text-red-400"
                              }
                            >
                              {ev.reason}
                            </span>
                            <Eye className="w-3.5 h-3.5 text-slate-400" />
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {/* Confirmation Dialog for Agent Token Revocation */}
      <ConfirmDialog
        open={pendingRevokeId !== null}
        title="Revoke Agent Capability Token?"
        description={`Triggering kill-switch revocation on ${pendingRevokeId} immediately invalidates this token and any attenuated child tokens.`}
        confirmLabel="Revoke Token"
        destructive
        onCancel={() => setPendingRevokeId(null)}
        onConfirm={() => pendingRevokeId && executeRevoke(pendingRevokeId)}
      />
    </div>
  );
};
