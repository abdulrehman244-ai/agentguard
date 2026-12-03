import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  Gauge,
  Link2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  api,
  AuditChainVerification,
  AuditEvent,
  ExecutionResult,
  MetricsSummary,
} from "../api";
import { EmptyState, InfoTooltip, ToastVariant } from "./ui";

interface AuditLatencyViewProps {
  refreshSignal: number;
  onTraceSelect: (trace: ExecutionResult) => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

export const AuditLatencyView: React.FC<AuditLatencyViewProps> = ({
  refreshSignal,
  onTraceSelect,
  notify,
}) => {
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [chainStatus, setChainStatus] = useState<AuditChainVerification | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [toolFilter, setToolFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [hoveredLatencyId, setHoveredLatencyId] = useState<string | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [lastVerifiedAt, setLastVerifiedAt] = useState<string | null>(null);
  const [showChainLinks, setShowChainLinks] = useState(false);
  const [digestCopied, setDigestCopied] = useState(false);
  const [loading, setLoading] = useState(false);

  const loadData = useCallback(
    async (showVerifyToast = false) => {
      setLoading(true);
      if (showVerifyToast) setVerifyingChain(true);
      try {
        const [m, a, c] = await Promise.all([
          api.metrics(),
          api.audit({ verdict: verdictFilter, tool: toolFilter }),
          api.verifyAuditChain(),
        ]);
        setMetrics(m);
        setEvents(a.events);
        setChainStatus(c);
        setLastVerifiedAt(
          new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          })
        );
        if (showVerifyToast) {
          setShowChainLinks(true);
          notify(
            c.valid ? "SHA-256 Hash Chain Verified" : "Audit Chain Integrity Failure!",
            c.valid ? "success" : "error",
            `${c.checked_events} link(s) verified · ${c.reason}`
          );
        }
      } catch (err) {
        notify(
          "Failed to refresh audit analytics",
          "error",
          err instanceof Error ? err.message : "Backend error"
        );
      } finally {
        setLoading(false);
        setVerifyingChain(false);
      }
    },
    [verdictFilter, toolFilter, notify]
  );

  useEffect(() => {
    loadData(false);
  }, [loadData, refreshSignal]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      (ev) =>
        ev.trace_id.toLowerCase().includes(q) ||
        ev.subject_agent.toLowerCase().includes(q) ||
        ev.requested_tool.toLowerCase().includes(q) ||
        (ev.requested_resource || "").toLowerCase().includes(q) ||
        ev.reason.toLowerCase().includes(q) ||
        (ev.token_id || "").toLowerCase().includes(q)
    );
  }, [events, searchQuery]);

  const handleCopyDigest = async () => {
    const digest = chainStatus?.head_hash || "0".repeat(64);
    try {
      await navigator.clipboard.writeText(digest);
      setDigestCopied(true);
      notify("Head Digest Copied", "success", `${digest.slice(0, 28)}…`);
      window.setTimeout(() => setDigestCopied(false), 1800);
    } catch {
      notify("Clipboard unavailable", "warning", "Select digest manually.");
    }
  };

  const handleExportJsonl = async () => {
    try {
      const jsonl = await api.exportAuditJsonl();
      const blob = new Blob([jsonl], { type: "application/x-ndjson" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `agentguard-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.jsonl`;
      a.click();
      URL.revokeObjectURL(url);
      notify("Audit ledger exported", "success", "Downloaded append-only JSONL log.");
    } catch {
      notify("Export failed", "error", "Could not export audit JSONL.");
    }
  };

  const handleOpenTrace = async (traceId: string) => {
    try {
      const detail = await api.traceDetail(traceId);
      onTraceSelect(detail);
    } catch {
      notify("Trace details unavailable", "warning", "Run a fresh simulation to inspect full trace.");
    }
  };

  const chartEvents = filteredEvents.slice(0, 10);
  const maxTotalMs = Math.max(0.1, ...chartEvents.map((e) => e.total_ms));
  const hoveredLatencyEvent = chartEvents.find((e) => e.event_id === hoveredLatencyId) ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Audit &amp; Latency Analytics
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Tamper-evident SHA-256 hash-chained event ledger with search, filtering, and
            sub-millisecond stage overhead telemetry.
          </p>
        </div>
        <button
          type="button"
          onClick={handleExportJsonl}
          className="h-9 px-3.5 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08] hover:border-cyan-500/50 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
        >
          <Download className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
          Export JSONL
        </button>
      </div>

      {/* SHA-256 Hash-Chain Integrity Bar with Interactive Link Verification */}
      <div
        className={`rounded-xl border backdrop-blur-xl overflow-hidden ${
          chainStatus?.valid !== false
            ? "bg-emerald-50/75 dark:bg-emerald-500/[0.08] border-emerald-200 dark:border-emerald-500/30"
            : "bg-red-50/80 dark:bg-red-500/10 border-red-300 dark:border-red-500/40"
        }`}
      >
        <div className="p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Link2
              className={`w-5 h-5 shrink-0 ${
                chainStatus?.valid !== false
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-red-600 dark:text-red-400"
              }`}
            />
            <div className="min-w-0">
              <div className="text-xs font-mono font-semibold text-slate-900 dark:text-white flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center">
                  SHA-256 AUDIT CHAIN: {chainStatus?.valid !== false ? "INTACT" : "TAMPERED"}
                  <InfoTooltip
                    label="Hash chain info"
                    text="Every audit event stores prev_hash and event_hash = SHA-256(prev_hash || canonical_event). Any historical edit breaks verification."
                  />
                </span>
                <span className="px-2 py-0.5 rounded bg-white/80 dark:bg-[#0B0F19]/80 border border-slate-200 dark:border-white/[0.08] text-[10px] text-cyan-700 dark:text-cyan-400">
                  {chainStatus?.checked_events ?? 0} verified link(s)
                </span>
                {lastVerifiedAt && (
                  <span className="text-[10px] font-normal text-slate-500 dark:text-slate-400">
                    checked {lastVerifiedAt}
                  </span>
                )}
              </div>
              <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 mt-0.5 flex items-center gap-2">
                <span className="truncate">
                  Head Digest: {(chainStatus?.head_hash || "0".repeat(64)).slice(0, 32)}…
                </span>
                <button
                  type="button"
                  onClick={handleCopyDigest}
                  className="inline-flex items-center gap-1 text-[10px] text-cyan-700 dark:text-cyan-400 hover:underline shrink-0"
                >
                  {digestCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {digestCopied ? "Copied" : "Copy"}
                </button>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {events.length > 0 && (
              <button
                type="button"
                onClick={() => setShowChainLinks((v) => !v)}
                className="h-8 px-3 rounded-lg bg-white/75 dark:bg-[#0B0F19]/60 border border-slate-200 dark:border-white/[0.1] hover:border-cyan-500/45 text-xs font-mono text-slate-700 dark:text-slate-300 transition-colors"
              >
                {showChainLinks ? "Hide Links" : "Inspect Links"}
              </button>
            )}
            <button
              type="button"
              disabled={verifyingChain}
              onClick={() => loadData(true)}
              className="h-8 px-3 rounded-lg bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-white/[0.12] hover:border-cyan-500/50 text-xs font-mono text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${verifyingChain ? "animate-spin" : ""}`} />
              {verifyingChain ? "Verifying..." : "Re-Verify Chain"}
            </button>
          </div>
        </div>

        {/* Visual Hash-Chain Link Proof Strip */}
        {showChainLinks && events.length > 0 && (
          <div className="px-4 pb-4 pt-2 border-t border-emerald-200/70 dark:border-emerald-500/20">
            <div className="flex items-center gap-2 overflow-x-auto pb-1">
              {events
                .slice(0, 5)
                .reverse()
                .map((ev, idx, arr) => (
                  <React.Fragment key={ev.event_id}>
                    <button
                      type="button"
                      onClick={() => handleOpenTrace(ev.trace_id)}
                      className="shrink-0 p-2.5 rounded-lg bg-white/85 dark:bg-[#0B0F19]/85 border border-emerald-200 dark:border-emerald-500/30 hover:border-cyan-500/60 text-left text-[10px] font-mono space-y-0.5 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-emerald-700 dark:text-emerald-400 inline-flex items-center gap-1 font-semibold">
                          <CheckCircle2 className="w-3 h-3" />
                          {ev.trace_id}
                        </span>
                        <span
                          className={
                            ev.verdict === "ALLOWED"
                              ? "text-emerald-600 dark:text-emerald-400"
                              : "text-red-500 dark:text-red-400"
                          }
                        >
                          {ev.verdict}
                        </span>
                      </div>
                      <div className="text-slate-500">prev: {ev.prev_hash.slice(0, 12)}…</div>
                      <div className="text-cyan-700 dark:text-cyan-400">
                        hash: {ev.event_hash.slice(0, 12)}…
                      </div>
                    </button>
                    {idx < arr.length - 1 && (
                      <span className="text-emerald-500 font-mono text-xs shrink-0">→</span>
                    )}
                  </React.Fragment>
                ))}
            </div>
          </div>
        )}
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="ag-glass-panel p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Total Events</span>
            <Activity className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-2">
            {metrics?.total_runs ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            {metrics?.allowed_count ?? 0} allowed · {metrics?.injections_detected ?? 0} injections
          </div>
        </div>

        <div className="ag-glass-panel p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Blocked Requests</span>
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-600 dark:text-red-400 mt-2">
            {metrics?.blocked_count ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            {metrics?.block_rate ?? 0}% block rate · {metrics?.dlp_blocks ?? 0} DLP blocks
          </div>
        </div>

        <div className="ag-glass-panel p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Avg Token Verify</span>
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-2">
            {(metrics?.avg_token_verify_ms ?? 0).toFixed(3)} ms
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            Avg quarantine: {(metrics?.avg_quarantine_ms ?? 0).toFixed(3)} ms
          </div>
        </div>

        <div className="ag-glass-panel p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>p95 Proxy Overhead</span>
            <Gauge className="w-4 h-4 text-amber-600 dark:text-amber-400" />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-300 mt-2">
            {(metrics?.p95_overhead_ms ?? 0).toFixed(3)} ms
          </div>
          <div className="text-[11px] text-slate-500 mt-1">Quarantine + Ed25519 verification</div>
        </div>
      </div>

      {/* Interactive Stacked Latency Breakdown Chart */}
      <div className="ag-glass-panel p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Per-Stage Latency Breakdown
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Hover any row for per-stage millisecond breakdown · click to open the full Trace
              Inspector
            </p>
          </div>
          <div className="flex items-center gap-4 text-[11px] font-mono text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-cyan-500" /> Quarantine
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> Token Verify
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-amber-400" /> Tool Exec
            </span>
          </div>
        </div>

        {/* Live Hover Inspection Strip */}
        {chartEvents.length > 0 && (
          <div className="ag-glass-subpanel px-3.5 py-2.5 min-h-[44px] flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            {hoveredLatencyEvent ? (
              <>
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-cyan-700 dark:text-cyan-400 font-semibold">
                    {hoveredLatencyEvent.trace_id}
                  </span>
                  <span
                    className={
                      hoveredLatencyEvent.verdict === "ALLOWED"
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-red-600 dark:text-red-400"
                    }
                  >
                    {hoveredLatencyEvent.verdict}
                  </span>
                  <span className="text-slate-500 truncate">{hoveredLatencyEvent.reason}</span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="text-cyan-600 dark:text-cyan-400">
                    Q: {hoveredLatencyEvent.quarantine_ms.toFixed(3)} ms
                  </span>
                  <span className="text-emerald-600 dark:text-emerald-400">
                    V: {hoveredLatencyEvent.token_verify_ms.toFixed(3)} ms
                  </span>
                  <span className="text-amber-600 dark:text-amber-400">
                    Exec: {hoveredLatencyEvent.tool_exec_ms.toFixed(3)} ms
                  </span>
                  <span className="text-slate-900 dark:text-white font-semibold">
                    Total: {hoveredLatencyEvent.total_ms.toFixed(3)} ms
                  </span>
                </div>
              </>
            ) : (
              <span className="text-slate-400">
                Hover or focus any stacked latency bar below to inspect Quarantine, Token Verify,
                and Tool Exec timings
              </span>
            )}
          </div>
        )}

        {chartEvents.length === 0 ? (
          <EmptyState
            icon={<Gauge className="w-5 h-5" />}
            title="No latency samples yet"
            description="Execute simulations in Attack Playground or Overview Quick Simulate to populate live per-stage latency bars."
          />
        ) : (
          <div className="space-y-1.5">
            {chartEvents.map((ev) => {
              const qPct = Math.max(2, (ev.quarantine_ms / maxTotalMs) * 100);
              const vPct = Math.max(2, (ev.token_verify_ms / maxTotalMs) * 100);
              const tPct =
                ev.tool_exec_ms > 0 ? Math.max(2, (ev.tool_exec_ms / maxTotalMs) * 100) : 0;
              const isHov = hoveredLatencyId === ev.event_id;
              return (
                <button
                  key={ev.event_id}
                  type="button"
                  onMouseEnter={() => setHoveredLatencyId(ev.event_id)}
                  onMouseLeave={() => setHoveredLatencyId(null)}
                  onFocus={() => setHoveredLatencyId(ev.event_id)}
                  onBlur={() => setHoveredLatencyId(null)}
                  onClick={() => handleOpenTrace(ev.trace_id)}
                  className={`w-full grid grid-cols-12 items-center gap-3 px-2 py-1.5 rounded-lg text-xs font-mono text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    isHov ? "bg-cyan-50/70 dark:bg-white/[0.04]" : "hover:bg-slate-50/70 dark:hover:bg-white/[0.025]"
                  }`}
                >
                  <div className="col-span-4 sm:col-span-3 truncate text-slate-700 dark:text-slate-300">
                    <span
                      className={
                        ev.verdict === "ALLOWED"
                          ? "text-emerald-600 dark:text-emerald-400"
                          : "text-red-600 dark:text-red-400"
                      }
                    >
                      ●
                    </span>{" "}
                    {ev.trace_id}
                  </div>
                  <div className="col-span-6 sm:col-span-7 bg-slate-100 dark:bg-[#080C15] h-4 rounded overflow-hidden border border-slate-200 dark:border-white/[0.07] flex">
                    <div
                      style={{ width: `${Math.min(100, qPct)}%` }}
                      className="bg-cyan-500 h-full"
                    />
                    <div
                      style={{ width: `${Math.min(100, vPct)}%` }}
                      className="bg-emerald-500 h-full"
                    />
                    {tPct > 0 && (
                      <div
                        style={{ width: `${Math.min(100, tPct)}%` }}
                        className="bg-amber-400 h-full"
                      />
                    )}
                  </div>
                  <div className="col-span-2 text-right text-slate-600 dark:text-slate-400">
                    {ev.total_ms.toFixed(3)} ms
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Searchable, Filterable, Expandable Audit Table */}
      <div className="ag-glass-panel overflow-hidden">
        <div className="p-4 border-b border-slate-200/80 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search trace ID, agent, tool, resource, or reason..."
              className="w-full h-9 pl-9 pr-3 rounded-lg bg-slate-50/90 dark:bg-[#080C15]/80 border border-slate-200 dark:border-white/[0.09] text-xs text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Quick Verdict Segmented Pills */}
            <div className="inline-flex p-0.5 rounded-lg bg-slate-100/90 dark:bg-[#080C15]/80 border border-slate-200 dark:border-white/[0.08]">
              {["ALL", "ALLOWED", "BLOCKED"].map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setVerdictFilter(v)}
                  className={`h-8 px-2.5 rounded-md text-[11px] font-mono font-medium transition-colors ${
                    verdictFilter === v
                      ? "bg-white dark:bg-[#1E293B] text-slate-900 dark:text-cyan-300 shadow-sm"
                      : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                  }`}
                >
                  {v === "ALL" ? "All" : v}
                </button>
              ))}
            </div>

            <select
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              className="h-9 px-3 rounded-lg bg-slate-50/90 dark:bg-[#080C15]/80 border border-slate-200 dark:border-white/[0.09] text-xs font-mono text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Tools</option>
              <option value="read_ticket">read_ticket</option>
              <option value="query_orders">query_orders</option>
              <option value="send_email">send_email</option>
            </select>
            <button
              type="button"
              onClick={() => loadData(false)}
              className="h-9 w-9 rounded-lg bg-slate-50/90 dark:bg-[#080C15]/80 border border-slate-200 dark:border-white/[0.09] flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
              aria-label="Refresh audit events"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50/80 dark:bg-[#080C15]/60 border-b border-slate-200/80 dark:border-white/[0.07] text-[11px] font-mono uppercase text-slate-500">
                <th className="py-3 px-4 w-8" />
                <th className="py-3 px-4">Trace &amp; Agent</th>
                <th className="py-3 px-4">Tool &amp; Resource</th>
                <th className="py-3 px-4">Verdict</th>
                <th className="py-3 px-4">Reason</th>
                <th className="py-3 px-4 text-right">Overhead</th>
                <th className="py-3 px-4 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-white/[0.05] text-xs font-mono">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-500">
                    No audit events match your search or filter criteria.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev) => {
                  const isOpen = expandedEventId === ev.event_id;
                  return (
                    <React.Fragment key={ev.event_id}>
                      <tr className="hover:bg-slate-50/80 dark:hover:bg-white/[0.03] transition-colors">
                        <td className="py-3 px-4">
                          <button
                            type="button"
                            onClick={() => setExpandedEventId(isOpen ? null : ev.event_id)}
                            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                            aria-label="Expand audit details"
                          >
                            {isOpen ? (
                              <ChevronDown className="w-4 h-4" />
                            ) : (
                              <ChevronRight className="w-4 h-4" />
                            )}
                          </button>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-cyan-700 dark:text-cyan-400">{ev.trace_id}</div>
                          <div className="text-[11px] text-slate-500">{ev.subject_agent}</div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-900 dark:text-white">{ev.requested_tool}</div>
                          <div className="text-[11px] text-slate-500 truncate max-w-[200px]">
                            {ev.requested_resource || "—"}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                              ev.verdict === "ALLOWED"
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                                : "bg-red-500/15 text-red-700 dark:text-red-400"
                            }`}
                          >
                            {ev.verdict}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300">{ev.reason}</td>
                        <td className="py-3 px-4 text-right text-slate-600 dark:text-slate-400">
                          {(ev.quarantine_ms + ev.token_verify_ms).toFixed(3)} ms
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => handleOpenTrace(ev.trace_id)}
                            className="h-7 px-2.5 rounded bg-slate-100 dark:bg-white/[0.04] border border-slate-200 dark:border-white/[0.1] hover:border-cyan-500 text-[11px] text-cyan-700 dark:text-cyan-400 inline-flex items-center gap-1 transition-colors"
                          >
                            <Eye className="w-3 h-3" /> Trace
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-slate-50/70 dark:bg-[#080C15]/70">
                          <td colSpan={7} className="px-6 py-4 text-[11px] space-y-2">
                            <div className="grid sm:grid-cols-3 gap-3">
                              <div>
                                <span className="text-slate-500">token_id:</span>{" "}
                                <span className="text-slate-800 dark:text-slate-200">
                                  {ev.token_id || "none"}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-500">parent_token_id:</span>{" "}
                                <span className="text-slate-800 dark:text-slate-200">
                                  {ev.parent_token_id || "root"}
                                </span>
                              </div>
                              <div>
                                <span className="text-slate-500">timestamp:</span>{" "}
                                <span className="text-slate-800 dark:text-slate-200">
                                  {ev.timestamp}
                                </span>
                              </div>
                            </div>
                            {ev.stripped_segments.length > 0 && (
                              <div className="text-amber-700 dark:text-amber-300">
                                Stripped Injections: {ev.stripped_segments.join(" | ")}
                              </div>
                            )}
                            {ev.dlp_findings.length > 0 && (
                              <div className="text-red-700 dark:text-red-300">
                                DLP Findings: {ev.dlp_findings.join(", ")}
                              </div>
                            )}
                            <div className="text-slate-500 break-all">
                              sha256:{ev.event_hash} (prev: {ev.prev_hash.slice(0, 18)}…)
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
