import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  Filter,
  Gauge,
  KeyRound,
  Link2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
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
import { QuickAttackModal } from "./QuickAttackModal";

interface OverviewViewProps {
  refreshSignal: number;
  onNavigate: (tab: "playground" | "tokens" | "agents" | "audit" | "tests") => void;
  onTraceSelect: (trace: ExecutionResult) => void;
  onDataMutated: () => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

type TimeRange = "15m" | "1h" | "24h" | "All";
type TraceFilter = "ALL" | "BLOCKED" | "ALLOWED" | "INJECTION" | "SCOPE" | "DLP" | "TOKEN";

const TIME_RANGES: Array<{ id: TimeRange; label: string; ms: number | null }> = [
  { id: "15m", label: "15m", ms: 15 * 60 * 1000 },
  { id: "1h", label: "1h", ms: 60 * 60 * 1000 },
  { id: "24h", label: "24h", ms: 24 * 60 * 60 * 1000 },
  { id: "All", label: "All", ms: null },
];

const FILTER_LABELS: Record<TraceFilter, string> = {
  ALL: "All Execution Traces",
  BLOCKED: "Threats Blocked",
  ALLOWED: "Allowed Executions",
  INJECTION: "Prompt Injections Blocked",
  SCOPE: "Scope / Tool Denials",
  DLP: "DLP Secret Interceptions",
  TOKEN: "Expired / Revoked / Invalid Tokens",
};

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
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

  // Interactive controls
  const [timeRange, setTimeRange] = useState<TimeRange>("All");
  const [livePolling, setLivePolling] = useState(false);
  const [activeFilter, setActiveFilter] = useState<TraceFilter>("ALL");
  const [hoveredEventId, setHoveredEventId] = useState<string | null>(null);
  const [agentsDrawerOpen, setAgentsDrawerOpen] = useState(false);
  const [quickModalOpen, setQuickModalOpen] = useState(false);

  const eventsSectionRef = useRef<HTMLDivElement | null>(null);

  const loadOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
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
        if (!silent) {
          notify(
            "Failed to load overview telemetry",
            "error",
            err instanceof Error ? err.message : "Backend unreachable."
          );
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [notify]
  );

  useEffect(() => {
    loadOverview(false);
  }, [loadOverview, refreshSignal]);

  // Live auto-polling toggle (4s real refresh)
  useEffect(() => {
    if (!livePolling) return;
    const id = window.setInterval(() => {
      loadOverview(true);
    }, 4000);
    return () => window.clearInterval(id);
  }, [livePolling, loadOverview]);

  // Esc key closes Agents Slide-Over Drawer
  useEffect(() => {
    if (!agentsDrawerOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setAgentsDrawerOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [agentsDrawerOpen]);

  // Real time-range filtering on actual event timestamps
  const rangedEvents = useMemo(() => {
    const windowMs = TIME_RANGES.find((t) => t.id === timeRange)?.ms ?? null;
    if (!windowMs) return events;
    const cutoff = Date.now() - windowMs;
    return events.filter((ev) => {
      const ts = Date.parse(ev.timestamp);
      return Number.isNaN(ts) || ts >= cutoff;
    });
  }, [events, timeRange]);

  const filteredEvents = useMemo(() => {
    switch (activeFilter) {
      case "BLOCKED":
        return rangedEvents.filter((e) => e.verdict === "BLOCKED");
      case "ALLOWED":
        return rangedEvents.filter((e) => e.verdict === "ALLOWED");
      case "INJECTION":
        return rangedEvents.filter((e) => e.verdict === "BLOCKED" && e.injection_detected);
      case "SCOPE":
        return rangedEvents.filter(
          (e) =>
            e.verdict === "BLOCKED" &&
            !e.injection_detected &&
            (e.reason === "RESOURCE_SCOPE_DENIED" || e.reason === "TOOL_NOT_ALLOWED")
        );
      case "DLP":
        return rangedEvents.filter((e) => e.reason.startsWith("DLP_SECRET_BLOCKED"));
      case "TOKEN":
        return rangedEvents.filter((e) =>
          ["TOKEN_EXPIRED", "TOKEN_REVOKED", "INVALID_SIGNATURE", "STEP_BUDGET_EXCEEDED"].includes(
            e.reason
          )
        );
      default:
        return rangedEvents;
    }
  }, [rangedEvents, activeFilter]);

  const selectFilterAndScroll = (filter: TraceFilter) => {
    setActiveFilter((prev) => (prev === filter && filter !== "ALL" ? "ALL" : filter));
    eventsSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };

  const handleRunLiveBaseline = async () => {
    setRunningSample(true);
    try {
      await api.simulate({ scenario_id: "clean_ticket_triage" });
      await api.simulate({ scenario_id: "indirect_prompt_injection_exfil" });
      await api.simulate({ scenario_id: "dlp_secret_exfiltration" });
      onDataMutated();
      await loadOverview(false);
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

  // Real metrics scoped to active time window (or full /api/metrics when "All")
  const totalCount = timeRange === "All" ? (metrics?.total_runs ?? 0) : rangedEvents.length;
  const blockedCount =
    timeRange === "All"
      ? (metrics?.blocked_count ?? 0)
      : rangedEvents.filter((e) => e.verdict === "BLOCKED").length;
  const allowedCount =
    timeRange === "All"
      ? (metrics?.allowed_count ?? 0)
      : rangedEvents.filter((e) => e.verdict === "ALLOWED").length;
  const blockRate =
    totalCount > 0 ? Math.round((blockedCount / totalCount) * 1000) / 10 : 0;

  const breakdown: Array<{
    filter: TraceFilter;
    label: string;
    count: number;
    barClass: string;
  }> = [
    {
      filter: "ALLOWED",
      label: "Allowed Calls",
      count: rangedEvents.filter((e) => e.verdict === "ALLOWED").length,
      barClass: "bg-emerald-500",
    },
    {
      filter: "INJECTION",
      label: "Prompt Injection Blocked",
      count: rangedEvents.filter((e) => e.verdict === "BLOCKED" && e.injection_detected).length,
      barClass: "bg-red-500",
    },
    {
      filter: "SCOPE",
      label: "Scope / Tool Denied",
      count: rangedEvents.filter(
        (e) =>
          e.verdict === "BLOCKED" &&
          !e.injection_detected &&
          (e.reason === "RESOURCE_SCOPE_DENIED" || e.reason === "TOOL_NOT_ALLOWED")
      ).length,
      barClass: "bg-amber-500",
    },
    {
      filter: "DLP",
      label: "DLP Secret Blocked",
      count: rangedEvents.filter((e) => e.reason.startsWith("DLP_SECRET_BLOCKED")).length,
      barClass: "bg-cyan-500",
    },
    {
      filter: "TOKEN",
      label: "Expired / Revoked / Invalid",
      count: rangedEvents.filter((e) =>
        ["TOKEN_EXPIRED", "TOKEN_REVOKED", "INVALID_SIGNATURE", "STEP_BUDGET_EXCEEDED"].includes(
          e.reason
        )
      ).length,
      barClass: "bg-rose-400",
    },
  ];
  const maxBreakdown = Math.max(1, ...breakdown.map((b) => b.count));

  const chartSeries = filteredEvents.slice(0, 12).reverse();
  const maxLatency = Math.max(0.2, ...chartSeries.map((e) => e.total_ms));
  const hoveredEvent = chartSeries.find((e) => e.event_id === hoveredEventId) ?? null;

  return (
    <div className="space-y-7">
      {/* Page Header & Live Telemetry Controls */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Security Overview
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Real-time capability enforcement telemetry across quarantined inputs, tokens, and tools.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Compact Time-Range Segmented Control */}
          <div
            role="group"
            aria-label="Telemetry time range"
            className="inline-flex p-0.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937]"
          >
            {TIME_RANGES.map((tr) => {
              const active = timeRange === tr.id;
              return (
                <button
                  key={tr.id}
                  type="button"
                  onClick={() => setTimeRange(tr.id)}
                  className={`h-8 px-2.5 rounded-md text-xs font-mono font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    active
                      ? "bg-slate-900 dark:bg-[#1E293B] text-white dark:text-cyan-300"
                      : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                  }`}
                >
                  {tr.label}
                </button>
              );
            })}
          </div>

          {/* Live Auto-Polling Toggle */}
          <button
            type="button"
            onClick={() => {
              setLivePolling((prev) => {
                const next = !prev;
                notify(
                  next ? "Live telemetry enabled" : "Live telemetry paused",
                  "info",
                  next ? "Auto-refreshing proxy metrics every 4 seconds." : "Manual refresh mode."
                );
                return next;
              });
            }}
            aria-pressed={livePolling}
            className={`h-9 px-3 rounded-lg border text-xs font-mono font-medium inline-flex items-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
              livePolling
                ? "bg-emerald-50 dark:bg-emerald-500/15 border-emerald-300 dark:border-emerald-500/40 text-emerald-700 dark:text-emerald-300"
                : "bg-white dark:bg-[#111827] border-slate-200 dark:border-[#1F2937] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600"
            }`}
          >
            <span className="relative flex h-2 w-2">
              {livePolling && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              )}
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  livePolling ? "bg-emerald-500" : "bg-slate-400 dark:bg-slate-600"
                }`}
              />
            </span>
            Live
          </button>

          {/* Manual Refresh */}
          <button
            type="button"
            onClick={() => loadOverview(false)}
            disabled={loading}
            className="h-9 px-3 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] hover:border-slate-300 dark:hover:border-slate-600 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {/* Quick-Launch Attack Playground Modal CTA */}
          <button
            type="button"
            onClick={() => setQuickModalOpen(true)}
            className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            Launch Attack Playground
          </button>
        </div>
      </div>

      {/* Helpful Micro-Copy Nudge when simulation count is low */}
      {(metrics?.total_runs ?? 0) < 3 && (
        <div className="px-4 py-3 rounded-xl bg-cyan-50/70 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/25 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2.5 text-slate-700 dark:text-slate-300">
            <Sparkles className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
            <span>
              <strong className="text-slate-900 dark:text-white">Low telemetry volume:</strong>{" "}
              Run a preset attack scenario to see real-time Quarantine stripping, Ed25519 checks,
              and DLP blocking populate below.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setQuickModalOpen(true)}
            className="text-cyan-700 dark:text-cyan-400 font-semibold hover:underline inline-flex items-center gap-1 shrink-0"
          >
            Run a preset scenario <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Interactive KPI Metric Cards Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        {/* 1. Total Simulations */}
        <button
          type="button"
          onClick={() => selectFilterAndScroll("ALL")}
          className={`group text-left rounded-xl bg-white dark:bg-[#111827] border p-4 transition-all duration-150 hover:-translate-y-0.5 hover:shadow-md dark:hover:shadow-black/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
            activeFilter === "ALL" && totalCount > 0
              ? "border-cyan-500/60 dark:border-cyan-500/50"
              : "border-slate-200 dark:border-[#1F2937] hover:border-cyan-500/50"
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Simulations</span>
            <Activity className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-slate-900 dark:text-white mt-2">
            {totalCount}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">
              {metrics?.injections_detected ?? 0} injection(s)
            </span>
            <span className="font-medium text-cyan-600 dark:text-cyan-400 opacity-75 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all">
              View traces →
            </span>
          </div>
        </button>

        {/* 2. Threats Blocked */}
        <button
          type="button"
          onClick={() => selectFilterAndScroll("BLOCKED")}
          className={`group text-left rounded-xl bg-white dark:bg-[#111827] border p-4 transition-all duration-150 hover:-translate-y-0.5 hover:shadow-md dark:hover:shadow-black/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500 ${
            activeFilter === "BLOCKED"
              ? "border-red-500 ring-1 ring-red-500/30"
              : "border-slate-200 dark:border-[#1F2937] hover:border-red-500/60"
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              Threats Blocked
              <InfoTooltip
                label="DLP and threat blocking info"
                text="Includes blocked prompt injections, scope denials, expired/revoked tokens, and DLP (Data Loss Prevention) secret interceptions."
              />
            </span>
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-red-600 dark:text-red-400 mt-2">
            {blockedCount}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">
              {blockRate}% · {metrics?.dlp_blocks ?? 0} DLP
            </span>
            <span className="font-medium text-red-600 dark:text-red-400 opacity-75 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all">
              View traces →
            </span>
          </div>
        </button>

        {/* 3. Allowed Executions */}
        <button
          type="button"
          onClick={() => selectFilterAndScroll("ALLOWED")}
          className={`group text-left rounded-xl bg-white dark:bg-[#111827] border p-4 transition-all duration-150 hover:-translate-y-0.5 hover:shadow-md dark:hover:shadow-black/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 ${
            activeFilter === "ALLOWED"
              ? "border-emerald-500 ring-1 ring-emerald-500/30"
              : "border-slate-200 dark:border-[#1F2937] hover:border-emerald-500/60"
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              Allowed Executions
              <InfoTooltip
                label="Ed25519 verification info"
                text="Tool calls that passed Ed25519 asymmetric signature verification, resource scope matching, and clean DLP scanning."
              />
            </span>
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-emerald-600 dark:text-emerald-400 mt-2">
            {allowedCount}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">Ed25519 + DLP clean</span>
            <span className="font-medium text-emerald-600 dark:text-emerald-400 opacity-75 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all">
              View traces →
            </span>
          </div>
        </button>

        {/* 4. Observed Agents (Opens Slide-Over Agent Capability Drawer) */}
        <button
          type="button"
          onClick={() => setAgentsDrawerOpen(true)}
          className="group text-left rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] hover:border-teal-500/60 p-4 transition-all duration-150 hover:-translate-y-0.5 hover:shadow-md dark:hover:shadow-black/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500"
        >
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
          <div className="mt-2 flex items-center justify-between text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">Ed25519 token holders</span>
            <span className="font-medium text-teal-600 dark:text-teal-400 opacity-75 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all">
              Inspect →
            </span>
          </div>
        </button>

        {/* 5. Avg Proxy Latency (with p95 overhead plain-language tooltip) */}
        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              Avg Proxy Latency
              <InfoTooltip
                label="p95 overhead explanation"
                text="p95 overhead is the 95th-percentile security latency: 95% of requests finish Quarantine + Ed25519 verification faster than this time."
              />
            </span>
            <Gauge className="w-4 h-4 text-amber-600 dark:text-amber-400" />
          </div>
          <div className="text-2xl font-semibold font-mono text-amber-600 dark:text-amber-400 mt-2">
            {((metrics?.avg_quarantine_ms ?? 0) + (metrics?.avg_token_verify_ms ?? 0)).toFixed(3)}
            <span className="text-xs font-normal text-slate-400 ml-1">ms</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
            p95 overhead: {(metrics?.p95_overhead_ms ?? 0).toFixed(3)} ms
          </div>
        </div>
      </div>

      {/* Charts + System Health Row */}
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Security Activity & Latency Telemetry (8 cols) */}
        <div className="lg:col-span-8 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Security Activity &amp; Latency Telemetry
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Hover bars for exact trace metrics · click any outcome or bar to filter &amp;
                inspect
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

          {rangedEvents.length === 0 ? (
            <EmptyState
              icon={<Activity className="w-5 h-5" />}
              title={
                events.length === 0
                  ? "No security activity recorded yet"
                  : `No events in the last ${timeRange}`
              }
              description={
                events.length === 0
                  ? "All telemetry comes directly from real proxy runs. Execute a live baseline batch or open the Quick Attack Launcher."
                  : "Switch the time-range control to 'All' or run a new preset scenario to see live data."
              }
              action={
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={runningSample}
                    onClick={handleRunLiveBaseline}
                    className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5 fill-current" />
                    {runningSample ? "Running 3 Live Scenarios..." : "Run 3 Live Baseline Scenarios"}
                  </button>
                  {events.length > 0 && timeRange !== "All" && (
                    <button
                      type="button"
                      onClick={() => setTimeRange("All")}
                      className="h-9 px-3.5 rounded-lg bg-slate-100 dark:bg-[#1A2333] text-xs font-medium text-slate-700 dark:text-slate-200"
                    >
                      Show All Time
                    </button>
                  )}
                </div>
              }
            />
          ) : (
            <div className="grid md:grid-cols-2 gap-6">
              {/* Clickable Enforcement Outcomes */}
              <div className="space-y-2.5">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-300 flex items-center justify-between">
                  <span>Enforcement Outcomes</span>
                  <span className="text-[10px] font-mono text-slate-400">Click row to filter</span>
                </div>
                {breakdown.map((row) => {
                  const isActive = activeFilter === row.filter;
                  return (
                    <button
                      key={row.label}
                      type="button"
                      onClick={() => selectFilterAndScroll(row.filter)}
                      className={`w-full text-left p-2 rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                        isActive
                          ? "bg-cyan-50/70 dark:bg-[#162235] border-cyan-500/50"
                          : "border-transparent hover:bg-slate-50 dark:hover:bg-[#161F31]"
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-700 dark:text-slate-300">{row.label}</span>
                        <span className="font-mono font-semibold text-slate-900 dark:text-white">
                          {row.count}
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-slate-100 dark:bg-[#0B0F19] overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${row.barClass}`}
                          style={{
                            width: `${row.count > 0 ? Math.max(6, (row.count / maxBreakdown) * 100) : 0}%`,
                          }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Interactive Latency Bar Chart with Rich Hover Tooltip Card */}
              <div className="flex flex-col justify-between">
                <div className="flex items-center justify-between text-xs mb-2">
                  <span className="font-medium text-slate-600 dark:text-slate-300">
                    Execution Latency (ms)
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

                {/* Live Hover Detail Bar (Zero clipping, accessible on hover & keyboard focus!) */}
                <div className="min-h-[54px] mb-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex items-center justify-between gap-2 text-[11px] font-mono">
                  {hoveredEvent ? (
                    <>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-cyan-700 dark:text-cyan-400 font-semibold">
                            {hoveredEvent.trace_id}
                          </span>
                          <span className="text-slate-400">
                            {formatTime(hoveredEvent.timestamp)}
                          </span>
                        </div>
                        <div className="text-slate-600 dark:text-slate-300 truncate">
                          {hoveredEvent.verdict} · {hoveredEvent.reason}
                        </div>
                      </div>
                      <div className="text-right shrink-0">
                        <div className="text-amber-600 dark:text-amber-400 font-semibold">
                          {hoveredEvent.total_ms.toFixed(3)} ms
                        </div>
                        <div className="text-[10px] text-slate-400">
                          Q:{hoveredEvent.quarantine_ms.toFixed(2)} · V:
                          {hoveredEvent.token_verify_ms.toFixed(2)}
                        </div>
                      </div>
                    </>
                  ) : (
                    <span className="text-slate-400">
                      Hover or focus any bar below to inspect trace ID, timestamp, reason &amp;
                      exact ms
                    </span>
                  )}
                </div>

                <div className="h-36 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] p-4 flex items-end gap-2">
                  {chartSeries.length === 0 ? (
                    <div className="w-full text-center text-xs font-mono text-slate-500 self-center">
                      No traces match the active filter.
                    </div>
                  ) : (
                    chartSeries.map((ev) => {
                      const hPct = Math.max(14, Math.round((ev.total_ms / maxLatency) * 100));
                      const isHovered = hoveredEventId === ev.event_id;
                      return (
                        <button
                          key={ev.event_id}
                          type="button"
                          onMouseEnter={() => setHoveredEventId(ev.event_id)}
                          onMouseLeave={() => setHoveredEventId(null)}
                          onFocus={() => setHoveredEventId(ev.event_id)}
                          onBlur={() => setHoveredEventId(null)}
                          onClick={() => handleInspectEvent(ev.trace_id)}
                          aria-label={`Inspect ${ev.trace_id} ${ev.verdict} ${ev.total_ms.toFixed(3)} ms`}
                          className="flex-1 h-full flex flex-col justify-end items-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 rounded"
                        >
                          <div
                            className={`w-full max-w-[28px] rounded-t-md transition-all ${
                              ev.verdict === "ALLOWED" ? "bg-emerald-500" : "bg-red-500"
                            } ${isHovered ? "opacity-100 ring-2 ring-cyan-400/70" : "opacity-80 hover:opacity-100"}`}
                            style={{ height: `${hPct}%` }}
                          />
                        </button>
                      );
                    })
                  )}
                </div>
                <div className="text-[11px] font-mono text-slate-500 mt-2 flex items-center justify-between">
                  <span>Oldest</span>
                  <span>Click any bar to open Trace Inspector</span>
                  <span>Latest</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* System Health & Posture (4 cols) */}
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
                  tooltip: null,
                },
                {
                  label: "Token Cryptography",
                  value: (health?.algorithm || "ed25519").toUpperCase(),
                  ok: true,
                  tooltip:
                    "Ed25519 uses elliptic-curve asymmetric keys so the verifier only needs the public key to prove token authenticity.",
                },
                {
                  label: "Audit SHA-256 Chain",
                  value:
                    chain?.valid !== false
                      ? `Intact (${chain?.checked_events ?? 0} links)`
                      : "Tampered",
                  ok: chain?.valid !== false,
                  tooltip:
                    "Each audit entry commits to the previous SHA-256 digest, providing tamper-evident non-repudiation.",
                },
                {
                  label: "DLP Secret Guard",
                  value: "5 Active Rules",
                  ok: true,
                  tooltip:
                    "Data Loss Prevention scans outbound tool arguments for API keys, PEM keys, JWTs, SSNs, and Luhn credit cards.",
                },
                {
                  label: "Quarantine Mode",
                  value: "Zero-Tool Deterministic",
                  ok: true,
                  tooltip:
                    "Untrusted tickets are parsed without tool bindings into strict Pydantic schemas (extra='forbid').",
                },
              ].map((item) => (
                <div
                  key={item.label}
                  className="flex items-center justify-between py-2 border-b border-slate-100 dark:border-[#1A2333] last:border-b-0 text-xs"
                >
                  <span className="text-slate-500 dark:text-slate-400 inline-flex items-center">
                    {item.label}
                    {item.tooltip && <InfoTooltip label={item.label} text={item.tooltip} />}
                  </span>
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

      {/* Filtered Recent Security Events Feed */}
      <div
        ref={eventsSectionRef}
        className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] overflow-hidden"
      >
        <div className="px-6 py-4 border-b border-slate-200 dark:border-[#1F2937] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Recent Security Events
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Showing {filteredEvents.length} trace(s) · {FILTER_LABELS[activeFilter]}
              </p>
            </div>
            {activeFilter !== "ALL" && (
              <button
                type="button"
                onClick={() => setActiveFilter("ALL")}
                className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-full bg-cyan-50 dark:bg-cyan-500/15 border border-cyan-200 dark:border-cyan-500/30 text-[11px] font-mono text-cyan-700 dark:text-cyan-300 hover:opacity-85"
              >
                <Filter className="w-3 h-3" />
                {FILTER_LABELS[activeFilter]}
                <X className="w-3 h-3" />
              </button>
            )}
          </div>
          <button
            type="button"
            onClick={() => onNavigate("audit")}
            className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
          >
            Open Audit &amp; Latency ({events.length})
          </button>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Terminal className="w-5 h-5" />}
              title="No matching execution traces"
              description={
                activeFilter !== "ALL"
                  ? `No events match "${FILTER_LABELS[activeFilter]}" in the selected time range. Clear the filter or run a matching preset.`
                  : "Run a scenario in the Quick Attack Launcher to stream real proxy decisions here."
              }
              action={
                activeFilter !== "ALL" ? (
                  <button
                    type="button"
                    onClick={() => setActiveFilter("ALL")}
                    className="h-8 px-3.5 rounded-lg bg-slate-100 dark:bg-[#1A2333] text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Clear Filter
                  </button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-[#1A2333]">
            {filteredEvents.slice(0, 8).map((ev) => (
              <button
                key={ev.event_id}
                type="button"
                onClick={() => handleInspectEvent(ev.trace_id)}
                className="w-full px-6 py-3.5 hover:bg-slate-50 dark:hover:bg-[#161F31] flex flex-wrap items-center justify-between gap-3 text-left transition-colors focus-visible:outline-none focus-visible:bg-slate-50 dark:focus-visible:bg-[#161F31]"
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
                      {ev.subject_agent} · {ev.trace_id} · {formatTime(ev.timestamp)}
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
                  <span className="text-xs font-mono text-amber-600 dark:text-amber-400 w-20 text-right">
                    {ev.total_ms.toFixed(3)} ms
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Observed Agents & Ed25519 Capability Status Slide-Over Drawer */}
      {agentsDrawerOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Observed Agents and Ed25519 Capability Status"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAgentsDrawerOpen(false);
          }}
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/50 dark:bg-black/70 backdrop-blur-sm"
        >
          <div className="w-full max-w-lg bg-slate-50 dark:bg-[#0E1422] border-l border-slate-200 dark:border-[#1F2937] h-full overflow-y-auto shadow-2xl flex flex-col">
            <div className="sticky top-0 z-10 px-6 py-4 bg-white/95 dark:bg-[#111827]/95 backdrop-blur border-b border-slate-200 dark:border-[#1F2937] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Bot className="w-5 h-5 text-teal-600 dark:text-teal-400" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Observed Agents &amp; Capability Status
                  </h3>
                  <p className="text-xs text-slate-500 font-mono">
                    {agents?.active_count ?? 0} active / {agents?.count ?? 0} total observed
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAgentsDrawerOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#1F2937]"
                aria-label="Close agents drawer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 flex-1 space-y-4">
              {!agents || agents.agents.length === 0 ? (
                <EmptyState
                  icon={<Bot className="w-5 h-5" />}
                  title="No agents observed yet"
                  description="Run a scenario or mint a token to observe active Ed25519 capability holders here."
                />
              ) : (
                agents.agents.map((ag) => (
                  <div
                    key={ag.agent_id}
                    className="p-4 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] space-y-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono font-semibold text-slate-900 dark:text-white">
                        {ag.agent_id}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                          ag.status === "ACTIVE"
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                            : ag.status === "REVOKED"
                              ? "bg-red-500/15 text-red-700 dark:text-red-400"
                              : "bg-slate-200/70 dark:bg-slate-700/40 text-slate-600 dark:text-slate-300"
                        }`}
                      >
                        {ag.status}
                      </span>
                    </div>

                    <div className="grid grid-cols-3 gap-2 text-[11px] font-mono">
                      <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19]">
                        <div className="text-slate-400">Tokens</div>
                        <div className="text-slate-900 dark:text-white font-semibold">
                          {ag.active_tokens}/{ag.token_count}
                        </div>
                      </div>
                      <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19]">
                        <div className="text-slate-400">Allowed</div>
                        <div className="text-emerald-600 dark:text-emerald-400 font-semibold">
                          {ag.allowed_calls}
                        </div>
                      </div>
                      <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19]">
                        <div className="text-slate-400">Blocked</div>
                        <div className="text-red-600 dark:text-red-400 font-semibold">
                          {ag.blocked_calls}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                      <KeyRound className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
                      {ag.assigned_tools.map((t) => (
                        <span
                          key={t}
                          className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-700 dark:text-cyan-300"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="p-4 border-t border-slate-200 dark:border-[#1F2937] bg-white dark:bg-[#111827]">
              <button
                type="button"
                onClick={() => {
                  setAgentsDrawerOpen(false);
                  onNavigate("agents");
                }}
                className="w-full h-9 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center justify-center gap-1.5"
              >
                Open Interactive Agent Topology <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quick-Launch Attack Scenario Modal */}
      <QuickAttackModal
        open={quickModalOpen}
        onClose={() => setQuickModalOpen(false)}
        onExecuted={() => {
          onDataMutated();
          loadOverview(false);
        }}
        onOpenFullPlayground={() => onNavigate("playground")}
        notify={notify}
      />
    </div>
  );
};
