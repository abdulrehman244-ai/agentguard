import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Download,
  Gauge,
  Link2,
  RefreshCw,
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

interface AuditLatencyViewProps {
  refreshSignal: number;
  onTraceSelect: (trace: ExecutionResult) => void;
}

export const AuditLatencyView: React.FC<AuditLatencyViewProps> = ({
  refreshSignal,
  onTraceSelect,
}) => {
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [chainStatus, setChainStatus] = useState<AuditChainVerification | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [toolFilter, setToolFilter] = useState<string>("ALL");
  const [loading, setLoading] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [m, a, c] = await Promise.all([
        api.metrics(),
        api.audit({ verdict: verdictFilter, tool: toolFilter }),
        api.verifyAuditChain(),
      ]);
      setMetrics(m);
      setEvents(a.events);
      setChainStatus(c);
    } finally {
      setLoading(false);
    }
  }, [verdictFilter, toolFilter]);

  useEffect(() => {
    loadData();
  }, [loadData, refreshSignal]);

  const handleExportJsonl = async () => {
    const jsonl = await api.exportAuditJsonl();
    const blob = new Blob([jsonl], { type: "application/x-ndjson" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `agentguard-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.jsonl`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRowClick = async (traceId: string) => {
    try {
      const detail = await api.traceDetail(traceId);
      onTraceSelect(detail);
    } catch {
      // Trace detail may not be cached if event came from another session
    }
  };

  const chartEvents = events.slice(0, 8);
  const maxTotalMs = Math.max(0.1, ...chartEvents.map((e) => e.total_ms));

  return (
    <div className="space-y-6">
      {/* SHA-256 Tamper-Evident Hash-Chain Integrity Banner */}
      <div
        className={`p-4 rounded-2xl border flex flex-wrap items-center justify-between gap-3 ${
          chainStatus?.valid !== false
            ? "bg-emerald-50/70 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30"
            : "bg-red-50 dark:bg-red-500/10 border-red-300 dark:border-red-500/40"
        }`}
      >
        <div className="flex items-center gap-3">
          <Link2
            className={`w-5 h-5 ${
              chainStatus?.valid !== false
                ? "text-emerald-600 dark:text-emerald-400"
                : "text-red-600 dark:text-red-400"
            }`}
          />
          <div>
            <div className="text-xs font-mono font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <span>
                SHA-256 AUDIT HASH CHAIN:{" "}
                {chainStatus?.valid !== false ? "INTACT (NON-REPUDIATION VERIFIED)" : "TAMPERED"}
              </span>
              <span className="px-2 py-0.5 rounded bg-white/80 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-[10px] text-cyan-700 dark:text-cyan-400">
                {chainStatus?.checked_events ?? 0} link(s) verified
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 mt-0.5">
              Head Digest:{" "}
              <code className="text-slate-800 dark:text-slate-200">
                {(chainStatus?.head_hash || "0".repeat(64)).slice(0, 28)}...
              </code>
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="px-3.5 py-1.5 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] hover:border-cyan-500/50 text-xs font-mono text-slate-800 dark:text-slate-200 transition"
        >
          Re-Verify Hash Chain
        </button>
      </div>

      {/* Top KPI Cards */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
            <span>TOTAL SIMULATIONS</span>
            <Activity className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-slate-900 dark:text-white mt-2 font-mono">
            {metrics?.total_runs ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {metrics?.allowed_count ?? 0} allowed · {metrics?.injections_detected ?? 0} injections
          </div>
        </div>

        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
            <span>ATTACKS BLOCKED</span>
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          </div>
          <div className="text-2xl font-bold text-red-600 dark:text-red-400 mt-2 font-mono">
            {metrics?.blocked_count ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Block rate:{" "}
            <span className="text-slate-900 dark:text-white font-mono">
              {metrics?.block_rate ?? 0}%
            </span>
          </div>
        </div>

        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
            <span>AVG TOKEN VERIFY</span>
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-600 dark:text-emerald-400 mt-2 font-mono">
            {(metrics?.avg_token_verify_ms ?? 0).toFixed(3)} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Avg quarantine:{" "}
            <span className="text-cyan-700 dark:text-cyan-300 font-mono">
              {(metrics?.avg_quarantine_ms ?? 0).toFixed(3)} ms
            </span>
          </div>
        </div>

        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
            <span>P95 PROXY OVERHEAD</span>
            <Gauge className="w-4 h-4 text-amber-600 dark:text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-amber-600 dark:text-amber-300 mt-2 font-mono">
            {(metrics?.p95_overhead_ms ?? 0).toFixed(3)} ms
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Quarantine + Ed25519 signature check
          </div>
        </div>
      </div>

      {/* Stacked Latency Breakdown Chart */}
      <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 shadow-sm dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Per-Stage Latency Breakdown (Recent Traces)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Stacked comparison of Quarantine Parser vs. Ed25519 Token Verification vs. Tool
              Execution
            </p>
          </div>
          <div className="flex items-center gap-4 text-[11px] font-mono text-slate-600 dark:text-slate-300">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-cyan-500 dark:bg-cyan-400" /> Quarantine
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 dark:bg-emerald-400" /> Token
              Verify
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-amber-500 dark:bg-amber-400" /> Tool Exec
            </span>
          </div>
        </div>

        {chartEvents.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 font-mono">
            Run simulations in the Attack Playground to populate live latency telemetry.
          </div>
        ) : (
          <div className="space-y-2.5">
            {chartEvents.map((ev) => {
              const qPct = Math.max(2, (ev.quarantine_ms / maxTotalMs) * 100);
              const vPct = Math.max(2, (ev.token_verify_ms / maxTotalMs) * 100);
              const tPct =
                ev.tool_exec_ms > 0 ? Math.max(2, (ev.tool_exec_ms / maxTotalMs) * 100) : 0;
              return (
                <div
                  key={ev.event_id}
                  className="grid grid-cols-12 items-center gap-3 text-xs font-mono"
                >
                  <div className="col-span-3 truncate text-slate-700 dark:text-slate-300">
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
                  <div className="col-span-7 bg-slate-100 dark:bg-[#0B0F19] h-5 rounded-md overflow-hidden border border-slate-200 dark:border-[#1F2937] flex">
                    <div
                      style={{ width: `${Math.min(100, qPct)}%` }}
                      className="bg-cyan-500/85 h-full"
                      title={`Quarantine: ${ev.quarantine_ms.toFixed(3)} ms`}
                    />
                    <div
                      style={{ width: `${Math.min(100, vPct)}%` }}
                      className="bg-emerald-500/85 h-full"
                      title={`Token Verify: ${ev.token_verify_ms.toFixed(3)} ms`}
                    />
                    {tPct > 0 && (
                      <div
                        style={{ width: `${Math.min(100, tPct)}%` }}
                        className="bg-amber-400/90 h-full"
                        title={`Tool Exec: ${ev.tool_exec_ms.toFixed(3)} ms`}
                      />
                    )}
                  </div>
                  <div className="col-span-2 text-right text-slate-600 dark:text-slate-400">
                    {ev.total_ms.toFixed(3)} ms
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Filterable Audit Lineage Table */}
      <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl overflow-hidden shadow-sm dark:shadow-none">
        <div className="p-4 border-b border-slate-200 dark:border-[#1F2937] flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Append-Only Audit Lineage Log
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Click any row to open the decoded capability token & quarantine diff drawer
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Verdicts</option>
              <option value="ALLOWED">ALLOWED</option>
              <option value="BLOCKED">BLOCKED</option>
            </select>
            <select
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Tools</option>
              <option value="read_ticket">read_ticket</option>
              <option value="query_orders">query_orders</option>
              <option value="send_email">send_email</option>
            </select>
            <button
              type="button"
              onClick={loadData}
              className="p-1.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
              aria-label="Refresh audit log"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button
              type="button"
              onClick={handleExportJsonl}
              className="px-3 py-1.5 rounded-lg bg-cyan-50 dark:bg-cyan-500/15 hover:bg-cyan-100 dark:hover:bg-cyan-500/25 border border-cyan-300 dark:border-cyan-500/40 text-cyan-800 dark:text-cyan-300 text-xs font-mono flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSONL
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 dark:bg-[#0E1422] border-b border-slate-200 dark:border-[#1F2937] text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400">
                <th className="py-3 px-4">Trace / Token</th>
                <th className="py-3 px-4">Tool & Resource</th>
                <th className="py-3 px-4">Verdict</th>
                <th className="py-3 px-4">Reason</th>
                <th className="py-3 px-4 text-right">Overhead</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-[#1F2937] text-xs font-mono">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500">
                    No audit events match the active filter.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr
                    key={ev.event_id}
                    onClick={() => handleRowClick(ev.trace_id)}
                    className="hover:bg-slate-50 dark:hover:bg-[#161F31] cursor-pointer transition"
                  >
                    <td className="py-3 px-4">
                      <div className="text-cyan-700 dark:text-cyan-300">{ev.trace_id}</div>
                      <div className="text-[11px] text-slate-500">
                        {ev.token_id || "no-token"}
                        {ev.parent_token_id ? ` ← ${ev.parent_token_id}` : ""}
                      </div>
                      {ev.event_hash && (
                        <div className="text-[10px] text-slate-400 dark:text-slate-500">
                          sha256:{ev.event_hash.slice(0, 14)}…
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-slate-900 dark:text-white">{ev.requested_tool}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {ev.requested_resource || "—"}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                          ev.verdict === "ALLOWED"
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30"
                            : "bg-red-500/15 text-red-700 dark:text-red-400 border border-red-500/30"
                        }`}
                      >
                        {ev.verdict}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-300">{ev.reason}</td>
                    <td className="py-3 px-4 text-right text-slate-700 dark:text-slate-300">
                      {(ev.quarantine_ms + ev.token_verify_ms).toFixed(3)} ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
