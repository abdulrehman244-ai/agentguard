import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  Gauge,
  Link2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  AgentsResponse,
  api,
  AuditChainVerification,
  AuditEvent,
  ExecutionResult,
  HealthStatus,
  MetricsSummary,
} from "../api";
import { EmptyState, InfoTooltip, ToastVariant } from "./ui";

interface OverviewViewProps {
  refreshSignal: number;
  onNavigate: (tab: "playground" | "tokens" | "agents" | "audit" | "tests") => void;
  onTraceSelect: (trace: ExecutionResult) => void;
  onDataMutated: () => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  refreshSignal,
  onNavigate,
  onTraceSelect,
  onDataMutated,
  notify,
}) => {
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [agents, setAgents] = useState<AgentsResponse | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [chain, setChain] = useState<AuditChainVerification | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningSample, setRunningSample] = useState(false);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    try {
      const [m, ag, au, h, ch] = await Promise.all([
        api.metrics(),
        api.agents(),
        api.audit(),
        api.health(),
        api.verifyAuditChain(),
      ]);
      setMetrics(m);
      setAgents(ag);
      setEvents(au.events);
      setHealth(h);
      setChain(ch);
    } catch (err) {
      notify(
        "Failed to load overview telemetry",
        "error",
        err instanceof Error ? err.message : "Backend unreachable."
      );
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview, refreshSignal]);

  const handleRunLiveBaseline = async () => {
    setRunningSample(true);
    try {
      await api.simulate({ scenario_id: "clean_ticket_triage" });
      await api.simulate({ scenario_id: "indirect_prompt_injection_exfil" });
      await api.simulate({ scenario_id: "dlp_secret_exfiltration" });
      onDataMutated();
      await loadOverview();
      notify(
        "Baseline simulations executed",
        "success",
        "Ran 3 real proxy scenarios (1 allowed, 2 blocked) through Ed25519 + DLP."
      );
    } catch (err) {
      notify(
        "Simulation failed",
        "error",
        err instanceof Error ? err.message : "Could not execute simulations."
      );
    } finally {
      setRunningSample(false);
    }
  };

  const handleInspectEvent = async (traceId: string) => {
    try {
      const detail = await api.traceDetail(traceId);
      onTraceSelect(detail);
    } catch {
      notify("Trace details unavailable", "warning", "Run a fresh simulation to inspect full trace.");
    }
  };

  // Real category counts derived strictly from actual audit events
  const breakdown = [
    {
      label: "Allowed Calls",
      count: events.filter((e) => e.verdict === "ALLOWED").length,
      barClass: "bg-emerald-500",
    },
    {
      label: "Prompt Injection Blocked",
      count: events.filter((e) => e.verdict === "BLOCKED" && e.injection_detected).length,
      barClass: "bg-red-500",
    },
    {
      label: "Scope / Tool Denied",
      count: events.filter(
        (e) =>
          e.verdict === "BLOCKED" &&
          !e.injection_detected &&
          (e.reason === "RESOURCE_SCOPE_DENIED" || e.reason === "TOOL_NOT_ALLOWED")
      ).length,
      barClass: "bg-amber-500",
    },
    {
      label: "DLP Secret Blocked",
      count: events.filter((e) => e.reason.startsWith("DLP_SECRET_BLOCKED")).length,
      barClass: "bg-cyan-500",
    },
    {
      label: "Expired / Revoked / Invalid",
      count: events.filter((e) =>
        ["TOKEN_EXPIRED", "TOKEN_REVOKED", "INVALID_SIGNATURE", "STEP_BUDGET_EXCEEDED"].includes(
          e.reason
        )
      ).length,
      barClass: "bg-rose-400",
    },
  ];
  const maxBreakdown = Math.max(1, ...breakdown.map((b) => b.count));

  const recentChart = events.slice(0, 10).reverse();
  const maxLatency = Math.max(0.2, ...recentChart.map((e) => e.total_ms));

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Security Overview
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Real-time capability enforcement telemetry across quarantined inputs, tokens, and tools.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={loadOverview}
            disabled={loading}
            className="h-9 px-3 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] hover:border-slate-300 dark:hover:border-slate-600 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => onNavigate("playground")}
            className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            Launch Attack Playground
          </button>
        </div>
      </div>

      {/* Primary KPI Strip (100% Real Data from /api/metrics + /api/agents) */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Simulations</span>
            <Activity className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-slate-900 dark:text-white mt-2">
            {metrics?.total_runs ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
            {metrics?.injections_detected ?? 0} prompt injection(s) caught
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Threats Blocked</span>
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-red-600 dark:text-red-400 mt-2">
            {metrics?.blocked_count ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
            {metrics?.block_rate ?? 0}% block rate · {metrics?.dlp_blocks ?? 0} DLP
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Allowed Executions</span>
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-emerald-600 dark:text-emerald-400 mt-2">
            {metrics?.allowed_count ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
            Verified Ed25519 + clean DLP
          </div>
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Observed Agents</span>
            <Bot className="w-4 h-4 text-teal-600 dark:text-teal-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-slate-900 dark:text-white mt-2">
            {agents?.active_count ?? 0}
            <span className="text-sm font-normal text-slate-400 ml-1">
              / {agents?.count ?? 0}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
            Active with valid capability tokens
          </div>
        </div>

        <div className="col-span-2 lg:col-span-1 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              Avg Proxy Latency
              <InfoTooltip
                label="Proxy latency info"
                text="Combined QuarantineParser + Ed25519 signature verification overhead measured via perf_counter()."
              />
            </span>
            <Gauge className="w-4 h-4 text-amber-600 dark:text-amber-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-slate-900 dark:text-white mt-2">
            {((metrics?.avg_quarantine_ms ?? 0) + (metrics?.avg_token_verify_ms ?? 0)).toFixed(3)}
            <span className="text-xs font-normal text-slate-400 ml-1">ms</span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
            p95 overhead: {(metrics?.p95_overhead_ms ?? 0).toFixed(3)} ms
          </div>
        </div>
      </div>

      {/* Charts + System Health Row */}
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Security Activity Charts (8 cols) */}
        <div className="lg:col-span-8 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Security Activity &amp; Latency Telemetry
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Live distribution of verdicts and per-trace latency from recorded proxy executions
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("audit")}
              className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
            >
              Full Analytics <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {events.length === 0 ? (
            <EmptyState
              icon={<Activity className="w-5 h-5" />}
              title="No security activity recorded yet"
              description="All metrics come directly from real proxy runs. Execute a live baseline batch or open Attack Playground to observe real-time telemetry."
              action={
                <button
                  type="button"
                  disabled={runningSample}
                  onClick={handleRunLiveBaseline}
                  className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  {runningSample ? "Running 3 Live Scenarios..." : "Run 3 Live Baseline Scenarios"}
                </button>
              }
            />
          ) : (
            <div className="grid md:grid-cols-2 gap-6">
              {/* Verdict Breakdown Bars */}
              <div className="space-y-3">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-300">
                  Enforcement Outcomes
                </div>
                {breakdown.map((row) => (
                  <div key={row.label} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-600 dark:text-slate-400">{row.label}</span>
                      <span className="font-mono font-medium text-slate-900 dark:text-white">
                        {row.count}
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-100 dark:bg-[#0B0F19] overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${row.barClass}`}
                        style={{ width: `${row.count > 0 ? Math.max(6, (row.count / maxBreakdown) * 100) : 0}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>

              {/* Recent Trace Latency SVG Bar Chart */}
              <div className="flex flex-col justify-between">
                <div className="flex items-center justify-between text-xs mb-2">
                  <span className="font-medium text-slate-600 dark:text-slate-300">
                    Recent Execution Latency (ms)
                  </span>
                  <div className="flex items-center gap-3 text-[10px] font-mono text-slate-500">
                    <span className="inline-flex items-center gap-1">
                      <span className="w-2 h-2 rounded-sm bg-emerald-500" /> Allowed
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="w-2 h-2 rounded-sm bg-red-500" /> Blocked
                    </span>
                  </div>
                </div>
                <div className="h-40 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] p-4 flex items-end gap-2">
                  {recentChart.map((ev) => {
                    const hPct = Math.max(12, Math.round((ev.total_ms / maxLatency) * 100));
                    return (
                      <button
                        key={ev.event_id}
                        type="button"
                        onClick={() => handleInspectEvent(ev.trace_id)}
                        title={`${ev.trace_id} · ${ev.verdict} (${ev.total_ms.toFixed(3)} ms)`}
                        className="flex-1 h-full flex flex-col justify-end items-center group"
                      >
                        <div
                          className={`w-full max-w-[28px] rounded-t-md transition-opacity group-hover:opacity-80 ${
                            ev.verdict === "ALLOWED" ? "bg-emerald-500" : "bg-red-500"
                          }`}
                          style={{ height: `${hPct}%` }}
                        />
                      </button>
                    );
                  })}
                </div>
                <div className="text-[11px] font-mono text-slate-500 mt-2 flex items-center justify-between">
                  <span>Oldest</span>
                  <span>Click any bar to inspect trace</span>
                  <span>Latest</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* System Health Indicators (4 cols) */}
        <div className="lg:col-span-4 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 flex flex-col justify-between space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              System Health &amp; Posture
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Live status from <code className="font-mono">/health</code> &amp; SHA-256 ledger
            </p>

            <div className="mt-5 space-y-3">
              {[
                {
                  label: "Proxy Engine",
                  value: health?.status === "ok" ? `Healthy (v${health.version})` : "Unavailable",
                  ok: health?.status === "ok",
                },
                {
                  label: "Token Cryptography",
                  value: (health?.algorithm || "ed25519").toUpperCase(),
                  ok: true,
                },
                {
                  label: "Audit SHA-256 Chain",
                  value: chain?.valid !== false ? `Intact (${chain?.checked_events ?? 0} links)` : "Tampered",
                  ok: chain?.valid !== false,
                },
                {
                  label: "Registered Sandbox Tools",
                  value: `${health?.registered_tools?.length ?? 0} active tools`,
                  ok: (health?.registered_tools?.length ?? 0) > 0,
                },
                {
                  label: "Quarantine Mode",
                  value: "Zero-Tool Deterministic",
                  ok: true,
                },
              ].map((item) => (
                <div
                  key={item.label}
                  className="flex items-center justify-between py-2 border-b border-slate-100 dark:border-[#1A2333] last:border-b-0 text-xs"
                >
                  <span className="text-slate-500 dark:text-slate-400">{item.label}</span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-mono font-medium ${
                      item.ok
                        ? "text-emerald-700 dark:text-emerald-400"
                        : "text-red-600 dark:text-red-400"
                    }`}
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {item.value}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-[11px] font-mono text-slate-500 dark:text-slate-400 flex items-center gap-2">
            <Link2 className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
            <span className="truncate">
              Head: {(chain?.head_hash || "0".repeat(64)).slice(0, 22)}…
            </span>
          </div>
        </div>
      </div>

      {/* Recent Security Events Feed */}
      <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-[#1F2937] flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Recent Security Events
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Latest tool authorization decisions recorded in the hash-chained ledger
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("audit")}
            className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
          >
            View all ({events.length})
          </button>
        </div>

        {events.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Terminal className="w-5 h-5" />}
              title="Audit ledger is empty"
              description="Run a scenario in Attack Playground or click 'Run 3 Live Baseline Scenarios' above to stream real events here."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-[#1A2333]">
            {events.slice(0, 6).map((ev) => (
              <button
                key={ev.event_id}
                type="button"
                onClick={() => handleInspectEvent(ev.trace_id)}
                className="w-full px-6 py-3.5 hover:bg-slate-50 dark:hover:bg-[#161F31] flex flex-wrap items-center justify-between gap-3 text-left transition-colors"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      ev.verdict === "ALLOWED" ? "bg-emerald-500" : "bg-red-500"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs font-mono">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {ev.requested_tool}
                      </span>
                      <span className="text-slate-400">→</span>
                      <span className="text-slate-600 dark:text-slate-300 truncate">
                        {ev.requested_resource || "default"}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                      {ev.subject_agent} · {ev.trace_id}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-mono font-medium ${
                      ev.verdict === "ALLOWED"
                        ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                        : "bg-red-500/10 text-red-700 dark:text-red-400"
                    }`}
                  >
                    {ev.reason}
                  </span>
                  <span className="text-xs font-mono text-slate-500 w-20 text-right">
                    {ev.total_ms.toFixed(3)} ms
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
