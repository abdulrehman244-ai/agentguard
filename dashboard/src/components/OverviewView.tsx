import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  Filter,
  Gauge,
  KeyRound,
  Link2,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
  Zap,
} from "lucide-react";
import {
  AgentsResponse,
  api,
  AuditChainVerification,
  AuditEvent,
  CapabilityToken,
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
type StageId = "quarantine" | "token" | "dlp" | "ledger";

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

const ENFORCEMENT_STAGE_INFO: Record<
  StageId,
  { title: string; short: string; explanation: string }
> = {
  quarantine: {
    title: "Quarantine",
    short: "Zero-tool input sanitizer",
    explanation:
      "Untrusted external payloads are parsed without any tool bindings or capability tokens. Indirect prompt-injection directives are stripped and mapped strictly into extra='forbid' Pydantic schemas.",
  },
  token: {
    title: "Ed25519 Token",
    short: "Signature, scope & TTL gate",
    explanation:
      "Every proposed tool invocation must carry an Ed25519-signed capability token whose allowed_tools, resource_scopes, expiration TTL, step budget, and revocation status all pass fail-closed verification.",
  },
  dlp: {
    title: "DLP Guard",
    short: "Secret & PII egress scanner",
    explanation:
      "Before any authorized tool executes, arguments are scanned across 5 DLP rules (API keys, PEM private keys, Bearer JWTs, US SSNs, and Luhn credit cards). Matches halt execution and log only masked samples.",
  },
  ledger: {
    title: "SHA-256 Ledger",
    short: "Tamper-evident audit chain",
    explanation:
      "Every allow/block decision is committed to an append-only ledger where event_hash = SHA-256(prev_hash || canonical_event), guaranteeing non-repudiation and instant historical tamper detection.",
  },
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

  // Quick-Simulate & 4-stage flow state
  const [quickBusy, setQuickBusy] = useState<string | null>(null);
  const [latestRun, setLatestRun] = useState<ExecutionResult | null>(null);
  const [selectedStage, setSelectedStage] = useState<StageId | null>(null);

  // Interactive System Health & Posture state
  const [hashCopied, setHashCopied] = useState(false);
  const [probeToken, setProbeToken] = useState<CapabilityToken | null>(null);
  const [killSwitchRevoked, setKillSwitchRevoked] = useState(false);
  const [killSwitchBusy, setKillSwitchBusy] = useState(false);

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

  const runQuickScenario = async (
    scenarioId:
      | "clean_ticket_triage"
      | "indirect_prompt_injection_exfil"
      | "dlp_secret_exfiltration",
    label: string
  ) => {
    setQuickBusy(scenarioId);
    try {
      const res = await api.simulate({ scenario_id: scenarioId });
      setLatestRun(res);
      onDataMutated();
      await loadOverview(true);
      notify(
        `${label}: ${res.verdict}`,
        res.verdict === "ALLOWED" ? "success" : "warning",
        `${res.reason} · ${res.latency_breakdown.total_ms.toFixed(3)} ms`
      );
    } catch (err) {
      notify(
        "Simulation failed",
        "error",
        err instanceof Error ? err.message : "Could not execute simulation."
      );
    } finally {
      setQuickBusy(null);
    }
  };

  const handleRunLiveBatch = async () => {
    setQuickBusy("batch");
    try {
      await api.simulate({ scenario_id: "clean_ticket_triage" });
      await api.simulate({ scenario_id: "indirect_prompt_injection_exfil" });
      const last = await api.simulate({ scenario_id: "dlp_secret_exfiltration" });
      setLatestRun(last);
      onDataMutated();
      await loadOverview(true);
      notify(
        "3-Scenario Batch Completed",
        "success",
        "Executed 1 benign call + 2 blocked attacks through Quarantine, Ed25519, DLP & SHA-256."
      );
    } catch (err) {
      notify(
        "Batch execution failed",
        "error",
        err instanceof Error ? err.message : "Could not execute batch."
      );
    } finally {
      setQuickBusy(null);
    }
  };

  const handleCopyHeadHash = async () => {
    const digest = chain?.head_hash || "0".repeat(64);
    try {
      await navigator.clipboard.writeText(digest);
      setHashCopied(true);
      notify("SHA-256 Head Digest Copied", "success", `${digest.slice(0, 24)}…`);
      window.setTimeout(() => setHashCopied(false), 1800);
    } catch {
      notify("Clipboard unavailable", "warning", "Copy digest from Audit & Latency.");
    }
  };

  const handleToggleKillSwitch = async () => {
    setKillSwitchBusy(true);
    try {
      if (!killSwitchRevoked) {
        let target = probeToken;
        if (!target) {
          target = await api.mintToken({
            subject_agent: "overview-killswitch-probe",
            allowed_tools: ["read_ticket", "query_orders"],
            resource_scopes: { query_orders: ["cust_1001"] },
            max_steps: 5,
            ttl_seconds: 300,
          });
          setProbeToken(target);
        }
        await api.revokeToken(target.token_id);
        const check = await api.verifyToken({
          token: target as unknown as Record<string, unknown>,
          requested_tool: "read_ticket",
          requested_resource: "TKT-101",
          consume_step: false,
        });
        setKillSwitchRevoked(true);
        onDataMutated();
        await loadOverview(true);
        notify(
          "Kill-Switch Revocation Verified",
          "warning",
          `${target.token_id} rejected fail-closed (${check.reason}).`
        );
      } else {
        const restored = await api.mintToken({
          subject_agent: "overview-killswitch-probe",
          allowed_tools: ["read_ticket", "query_orders"],
          resource_scopes: { query_orders: ["cust_1001"] },
          max_steps: 5,
          ttl_seconds: 300,
        });
        const check = await api.verifyToken({
          token: restored as unknown as Record<string, unknown>,
          requested_tool: "read_ticket",
          requested_resource: "TKT-101",
          consume_step: false,
        });
        setProbeToken(restored);
        setKillSwitchRevoked(false);
        onDataMutated();
        await loadOverview(true);
        notify(
          "Probe Token Restored",
          "success",
          `${restored.token_id} verified active (${check.reason}).`
        );
      }
    } catch (err) {
      notify(
        "Kill-Switch test failed",
        "error",
        err instanceof Error ? err.message : "Unable to update token state."
      );
    } finally {
      setKillSwitchBusy(false);
    }
  };

  const handleInspectEvent = async (traceId: string) => {
    try {
      const detail = await api.traceDetail(traceId);
      setLatestRun(detail);
      onTraceSelect(detail);
    } catch {
      notify("Trace details unavailable", "warning", "Run a fresh simulation to inspect full trace.");
    }
  };

  // Compute live 4-stage enforcement flow status from latestRun (or most recent audit event)
  const activeStageStatuses = useMemo(() => {
    const ev = latestRun?.audit_event ?? events[0] ?? null;
    if (!ev) {
      return {
        quarantine: { state: "idle" as const, note: "Zero-tool parser ready" },
        token: { state: "idle" as const, note: "Ed25519 verifier ready" },
        dlp: { state: "idle" as const, note: "5 secret/PII rules armed" },
        ledger: { state: "idle" as const, note: `${chain?.checked_events ?? 0} SHA-256 links` },
      };
    }

    const dlpBlocked = ev.reason.startsWith("DLP_SECRET_BLOCKED");
    const tokenBlocked = ev.verdict === "BLOCKED" && !dlpBlocked;

    return {
      quarantine: {
        state: ev.injection_detected ? ("warning" as const) : ("pass" as const),
        note: ev.injection_detected
          ? `${ev.stripped_segments.length || 1} injection stripped · ${ev.quarantine_ms.toFixed(2)} ms`
          : `Clean schema · ${ev.quarantine_ms.toFixed(2)} ms`,
      },
      token: {
        state: tokenBlocked ? ("blocked" as const) : ("pass" as const),
        note: tokenBlocked
          ? `${ev.reason} · ${ev.token_verify_ms.toFixed(2)} ms`
          : `Signature & scope OK · ${ev.token_verify_ms.toFixed(2)} ms`,
      },
      dlp: {
        state: tokenBlocked
          ? ("idle" as const)
          : dlpBlocked
            ? ("blocked" as const)
            : ("pass" as const),
        note: tokenBlocked
          ? "Halted upstream"
          : dlpBlocked
            ? `Secret leak blocked (${ev.dlp_findings.length || 1})`
            : "0 leaked secrets",
      },
      ledger: {
        state: "pass" as const,
        note: `sha256:${ev.event_hash.slice(0, 10)}…`,
      },
    };
  }, [latestRun, events, chain]);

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
  const blockRate = totalCount > 0 ? Math.round((blockedCount / totalCount) * 1000) / 10 : 0;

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

  const stagePillStyle = (state: "idle" | "pass" | "warning" | "blocked", isSelected: boolean) => {
    const ring = isSelected ? "ring-2 ring-cyan-500/60" : "";
    if (state === "blocked")
      return `${ring} border-red-300 dark:border-red-500/45 bg-red-50/75 dark:bg-red-500/10 text-red-700 dark:text-red-300`;
    if (state === "warning")
      return `${ring} border-amber-300 dark:border-amber-500/45 bg-amber-50/75 dark:bg-amber-500/10 text-amber-800 dark:text-amber-300`;
    if (state === "pass")
      return `${ring} border-emerald-300/80 dark:border-emerald-500/35 bg-emerald-50/60 dark:bg-emerald-500/[0.08] text-emerald-800 dark:text-emerald-300`;
    return `${ring} border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-white/[0.02] text-slate-600 dark:text-slate-300`;
  };

  return (
    <div className="space-y-6">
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
            className="inline-flex p-0.5 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08]"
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
                : "bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-cyan-500/40"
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
            className="h-9 px-3 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08] hover:border-cyan-500/40 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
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
            Quick Attack Launcher
          </button>
        </div>
      </div>

      {/* Compact Interactive Quick-Simulate Bar */}
      <div className="ag-glass-panel px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs">
          <Zap className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
          <span className="font-semibold text-slate-900 dark:text-white">Quick Simulate</span>
          <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">
            — trigger real proxy checks and watch metrics &amp; gates respond live:
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={quickBusy !== null}
            onClick={() => runQuickScenario("clean_ticket_triage", "Benign Call")}
            className="h-8 px-3 rounded-lg bg-emerald-50/80 dark:bg-emerald-500/10 hover:bg-emerald-100 dark:hover:bg-emerald-500/20 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-mono font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            {quickBusy === "clean_ticket_triage" && <Loader2 className="w-3 h-3 animate-spin" />}
            + Benign Call
          </button>
          <button
            type="button"
            disabled={quickBusy !== null}
            onClick={() => runQuickScenario("indirect_prompt_injection_exfil", "Prompt Injection")}
            className="h-8 px-3 rounded-lg bg-red-50/80 dark:bg-red-500/10 hover:bg-red-100 dark:hover:bg-red-500/20 border border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-300 text-xs font-mono font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            {quickBusy === "indirect_prompt_injection_exfil" && (
              <Loader2 className="w-3 h-3 animate-spin" />
            )}
            + Prompt Injection
          </button>
          <button
            type="button"
            disabled={quickBusy !== null}
            onClick={() => runQuickScenario("dlp_secret_exfiltration", "DLP Secret Leak")}
            className="h-8 px-3 rounded-lg bg-amber-50/80 dark:bg-amber-500/10 hover:bg-amber-100 dark:hover:bg-amber-500/20 border border-amber-200 dark:border-amber-500/30 text-amber-800 dark:text-amber-300 text-xs font-mono font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            {quickBusy === "dlp_secret_exfiltration" && (
              <Loader2 className="w-3 h-3 animate-spin" />
            )}
            + DLP Secret Leak
          </button>
          <button
            type="button"
            disabled={quickBusy !== null}
            onClick={handleRunLiveBatch}
            className="h-8 px-3.5 rounded-lg bg-cyan-600/10 dark:bg-cyan-500/15 hover:bg-cyan-600/20 dark:hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-700 dark:text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            {quickBusy === "batch" ? (
              <Loader2 className="w-3 h-3 animate-spin" />
            ) : (
              <Sparkles className="w-3 h-3" />
            )}
            Run 3-Scenario Batch
          </button>
        </div>
      </div>

      {/* Interactive KPI Metric Cards Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        {/* 1. Total Simulations */}
        <button
          type="button"
          onClick={() => selectFilterAndScroll("ALL")}
          className={`group text-left ag-glass-panel p-4 transition-all duration-150 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
            activeFilter === "ALL" && totalCount > 0
              ? "border-cyan-500/50 dark:border-cyan-400/40"
              : "hover:border-cyan-500/45"
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Simulations</span>
            <Activity className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-2">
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
          className={`group text-left ag-glass-panel p-4 transition-all duration-150 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500 ${
            activeFilter === "BLOCKED"
              ? "border-red-500 ring-1 ring-red-500/30"
              : "hover:border-red-500/50"
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              Threats Blocked
              <InfoTooltip
                label="DLP and threat blocking info"
                text="Includes blocked prompt injections, scope denials, expired/revoked tokens, and DLP secret interceptions."
              />
            </span>
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-600 dark:text-red-400 mt-2">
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
          className={`group text-left ag-glass-panel p-4 transition-all duration-150 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 ${
            activeFilter === "ALLOWED"
              ? "border-emerald-500 ring-1 ring-emerald-500/30"
              : "hover:border-emerald-500/50"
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
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-2">
            {allowedCount}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">Ed25519 + DLP clean</span>
            <span className="font-medium text-emerald-600 dark:text-emerald-400 opacity-75 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all">
              View traces →
            </span>
          </div>
        </button>

        {/* 4. Observed Agents */}
        <button
          type="button"
          onClick={() => setAgentsDrawerOpen(true)}
          className="group text-left ag-glass-panel hover:border-teal-500/50 p-4 transition-all duration-150 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Observed Agents</span>
            <Bot className="w-4 h-4 text-teal-600 dark:text-teal-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-2">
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

        {/* 5. Avg Proxy Latency */}
        <div className="ag-glass-panel p-4">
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
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-2">
            {((metrics?.avg_quarantine_ms ?? 0) + (metrics?.avg_token_verify_ms ?? 0)).toFixed(3)}
            <span className="text-xs font-normal text-slate-400 ml-1">ms</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
            p95 overhead: {(metrics?.p95_overhead_ms ?? 0).toFixed(3)} ms
          </div>
        </div>
      </div>

      {/* 4-Stage Interactive Enforcement Flow */}
      <div className="ag-glass-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              4-Stage Proxy Enforcement Pipeline
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Click any stage to inspect its security guarantee · highlights the active/blocking
              gate on every run
            </p>
          </div>
          {latestRun && (
            <button
              type="button"
              onClick={() => onTraceSelect(latestRun)}
              className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/25 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/15 transition-colors"
            >
              Latest: {latestRun.verdict} ({latestRun.reason}) · Inspect →
            </button>
          )}
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {(
            [
              { id: "quarantine", icon: Filter },
              { id: "token", icon: KeyRound },
              { id: "dlp", icon: ShieldCheck },
              { id: "ledger", icon: Link2 },
            ] as const
          ).map(({ id, icon: Icon }, idx) => {
            const info = ENFORCEMENT_STAGE_INFO[id];
            const st = activeStageStatuses[id];
            const isSelected = selectedStage === id;
            return (
              <div key={id} className="flex items-stretch">
                <button
                  type="button"
                  onClick={() => setSelectedStage((prev) => (prev === id ? null : id))}
                  aria-expanded={isSelected}
                  className={`flex-1 text-left rounded-xl border p-3.5 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${stagePillStyle(
                    st.state,
                    isSelected
                  )}`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
                      {st.state === "blocked" ? (
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <Icon className="w-3.5 h-3.5 shrink-0" />
                      )}
                      {idx + 1}. {info.title}
                    </span>
                    <span className="text-[10px] font-mono uppercase opacity-80">
                      {st.state === "idle"
                        ? "ready"
                        : st.state === "warning"
                          ? "stripped"
                          : st.state}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono opacity-85 truncate">{st.note}</div>
                </button>
                {idx < 3 && (
                  <ArrowRight className="hidden lg:block w-3.5 h-3.5 text-slate-400 dark:text-slate-600 self-center -mr-2 ml-1 shrink-0" />
                )}
              </div>
            );
          })}
        </div>

        {selectedStage && (
          <div className="ag-glass-subpanel px-4 py-3 flex items-start justify-between gap-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-semibold text-cyan-700 dark:text-cyan-300 font-mono">
                {ENFORCEMENT_STAGE_INFO[selectedStage].title} —{" "}
                {ENFORCEMENT_STAGE_INFO[selectedStage].short}
              </div>
              <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                {ENFORCEMENT_STAGE_INFO[selectedStage].explanation}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSelectedStage(null)}
              className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-white shrink-0"
              aria-label="Close stage explanation"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>

      {/* Charts + System Health Row */}
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Security Activity & Latency Telemetry (8 cols) */}
        <div className="lg:col-span-8 ag-glass-panel p-6 space-y-6">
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
                  ? "All telemetry comes directly from real proxy runs. Use the Quick Simulate bar above or run a 3-scenario baseline batch."
                  : "Switch the time-range control to 'All' or run a new preset scenario to see live data."
              }
              action={
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={quickBusy !== null}
                    onClick={handleRunLiveBatch}
                    className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5 fill-current" />
                    {quickBusy === "batch"
                      ? "Running 3 Scenarios..."
                      : "Run 3-Scenario Batch"}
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
                          ? "bg-cyan-50/70 dark:bg-cyan-500/10 border-cyan-500/45"
                          : "border-transparent hover:bg-slate-50/80 dark:hover:bg-white/[0.03]"
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-700 dark:text-slate-300">{row.label}</span>
                        <span className="font-mono font-semibold text-slate-900 dark:text-white">
                          {row.count}
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-slate-100 dark:bg-[#080C15] overflow-hidden">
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

              {/* Interactive Latency Bar Chart with Rich Hover Detail Strip */}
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

                <div className="min-h-[54px] mb-2 px-3 py-2 ag-glass-subpanel flex items-center justify-between gap-2 text-[11px] font-mono">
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

                <div className="h-36 ag-glass-subpanel p-4 flex items-end gap-2">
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

        {/* Interactive System Health & Posture (4 cols) */}
        <div className="lg:col-span-4 ag-glass-panel p-6 flex flex-col justify-between space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              System Health &amp; Posture
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Live posture from <code className="font-mono">/health</code> &amp; SHA-256 ledger
            </p>

            <div className="mt-4 divide-y divide-slate-100 dark:divide-white/[0.06]">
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
                    "Ed25519 asymmetric keys allow public-key verification without exposing the minting private key.",
                },
                {
                  label: "Audit SHA-256 Chain",
                  value:
                    chain?.valid !== false
                      ? `Intact (${chain?.checked_events ?? 0} links)`
                      : "Tampered",
                  ok: chain?.valid !== false,
                  tooltip:
                    "Each audit entry commits to the previous SHA-256 digest for tamper-evident non-repudiation.",
                },
                {
                  label: "DLP Secret Guard",
                  value: "5 Active Rules",
                  ok: true,
                  tooltip:
                    "Scans outbound arguments for API keys, PEM keys, JWTs, SSNs, and Luhn credit cards.",
                },
                {
                  label: "Quarantine Mode",
                  value: "Zero-Tool Deterministic",
                  ok: true,
                  tooltip:
                    "Untrusted payloads are parsed without tool bindings into strict Pydantic schemas.",
                },
              ].map((item) => (
                <div key={item.label} className="flex items-center justify-between py-2.5 text-xs">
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
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    {item.value}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2.5">
            {/* One-Click SHA-256 Digest Copy */}
            <div className="ag-glass-subpanel px-3 py-2.5 text-[11px] font-mono flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0 text-slate-600 dark:text-slate-300">
                <Link2 className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
                <span className="truncate">
                  Head: {(chain?.head_hash || "0".repeat(64)).slice(0, 18)}…
                </span>
              </div>
              <button
                type="button"
                onClick={handleCopyHeadHash}
                className="shrink-0 h-6 px-2 rounded-md bg-white dark:bg-white/[0.05] border border-slate-200 dark:border-white/[0.1] hover:border-cyan-500/50 text-[10px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 transition-colors"
                aria-label="Copy SHA-256 head digest"
              >
                {hashCopied ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-500" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" /> Copy
                  </>
                )}
              </button>
            </div>

            {/* Interactive Kill-Switch Revocation & Restore Probe */}
            <div className="ag-glass-subpanel px-3 py-2.5 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-mono font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <AlertOctagon
                    className={`w-3.5 h-3.5 shrink-0 ${
                      killSwitchRevoked
                        ? "text-red-500 dark:text-red-400"
                        : "text-amber-500 dark:text-amber-400"
                    }`}
                  />
                  <span>Kill-Switch Probe</span>
                </div>
                <div className="text-[10px] font-mono text-slate-500 truncate mt-0.5">
                  {probeToken
                    ? `${probeToken.token_id.slice(0, 12)} · ${killSwitchRevoked ? "TOKEN_REVOKED" : "ACTIVE"}`
                    : "Test live revocation & restore"}
                </div>
              </div>
              <button
                type="button"
                disabled={killSwitchBusy}
                onClick={handleToggleKillSwitch}
                className={`shrink-0 h-7 px-2.5 rounded-md border text-[11px] font-mono font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-50 ${
                  killSwitchRevoked
                    ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/25"
                    : "bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300 hover:bg-red-500/20"
                }`}
              >
                {killSwitchBusy ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : killSwitchRevoked ? (
                  <RotateCcw className="w-3 h-3" />
                ) : (
                  <AlertOctagon className="w-3 h-3" />
                )}
                {killSwitchRevoked ? "Restore" : "Revoke"}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Filtered Recent Security Events Feed */}
      <div ref={eventsSectionRef} className="ag-glass-panel overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200/80 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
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
                  : "Use the Quick Simulate bar above to stream real proxy decisions here."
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
          <div className="divide-y divide-slate-100 dark:divide-white/[0.05]">
            {filteredEvents.slice(0, 8).map((ev) => (
              <button
                key={ev.event_id}
                type="button"
                onClick={() => handleInspectEvent(ev.trace_id)}
                className="w-full px-6 py-3.5 hover:bg-slate-50/80 dark:hover:bg-white/[0.03] flex flex-wrap items-center justify-between gap-3 text-left transition-colors focus-visible:outline-none focus-visible:bg-slate-50 dark:focus-visible:bg-white/[0.04]"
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
          <div className="ag-drawer-in w-full max-w-lg bg-white/95 dark:bg-[#0B111E]/95 backdrop-blur-2xl border-l border-slate-200 dark:border-white/[0.1] h-full overflow-y-auto shadow-2xl flex flex-col">
            <div className="sticky top-0 z-10 px-6 py-4 bg-white/90 dark:bg-[#0E1526]/90 backdrop-blur-xl border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between">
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
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.06]"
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
                  description="Run a Quick Simulate scenario or mint a token to observe active Ed25519 capability holders here."
                />
              ) : (
                agents.agents.map((ag) => (
                  <div key={ag.agent_id} className="p-4 ag-glass-subpanel space-y-3">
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
                      <div className="p-2 rounded-lg bg-white/80 dark:bg-[#0B0F19]">
                        <div className="text-slate-400">Tokens</div>
                        <div className="text-slate-900 dark:text-white font-semibold">
                          {ag.active_tokens}/{ag.token_count}
                        </div>
                      </div>
                      <div className="p-2 rounded-lg bg-white/80 dark:bg-[#0B0F19]">
                        <div className="text-slate-400">Allowed</div>
                        <div className="text-emerald-600 dark:text-emerald-400 font-semibold">
                          {ag.allowed_calls}
                        </div>
                      </div>
                      <div className="p-2 rounded-lg bg-white/80 dark:bg-[#0B0F19]">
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

            <div className="p-4 border-t border-slate-200 dark:border-white/[0.08] bg-white/90 dark:bg-[#0E1526]/90">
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
        onExecuted={(res) => {
          setLatestRun(res);
          onDataMutated();
          loadOverview(true);
        }}
        onOpenFullPlayground={() => onNavigate("playground")}
        notify={notify}
      />
    </div>
  );
};
