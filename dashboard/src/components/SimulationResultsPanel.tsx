import React, { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  Eye,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
  AlertTriangle,
} from "lucide-react";
import { ExecutionResult } from "../api";

interface SimulationResultsPanelProps {
  result: ExecutionResult;
  onInspectTrace: (trace: ExecutionResult) => void;
  onExportSuccess: () => void;
}

export const SimulationResultsPanel: React.FC<SimulationResultsPanelProps> = React.memo(({
  result,
  onInspectTrace,
  onExportSuccess,
}) => {
  const [showRawLogs, setShowRawLogs] = useState(false);
  const isAllowed = result.verdict === "ALLOWED";
  const token = result.token_snapshot;

  const handleExportReport = () => {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `agentguard-simulation-${result.trace_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onExportSuccess();
  };

  // Derive exact security checks strictly from real ExecutionResult fields
  const reason = result.verification.reason;
  const sigFailed = ["MISSING_TOKEN", "MALFORMED_TOKEN", "ALGORITHM_MISMATCH", "INVALID_SIGNATURE"].includes(
    reason
  );
  const revokedOrExpired = ["TOKEN_EXPIRED", "TOKEN_REVOKED", "STEP_BUDGET_EXCEEDED"].includes(reason);
  const toolOrScopeFailed = ["TOOL_NOT_ALLOWED", "RESOURCE_SCOPE_DENIED"].includes(reason);

  const checks = [
    {
      name: "Zero-Tool Quarantine Parser",
      status: result.quarantine.injection_detected ? "warning" : "pass",
      detail: result.quarantine.injection_detected
        ? `Stripped ${result.quarantine.stripped_segments.length} malicious directive(s)`
        : `Clean ${result.quarantine.schema_name} extraction`,
      ms: `${result.latency_breakdown.quarantine_ms.toFixed(3)} ms`,
    },
    {
      name: "Ed25519 Cryptographic Signature",
      status: sigFailed ? "fail" : "pass",
      detail: sigFailed ? reason : `Verified (${token?.algorithm?.toUpperCase() || "ED25519"})`,
      ms: `${result.latency_breakdown.token_verify_ms.toFixed(3)} ms`,
    },
    {
      name: "TTL, Revocation & Step Budget",
      status: sigFailed ? "skipped" : revokedOrExpired ? "fail" : "pass",
      detail: sigFailed
        ? "Halted at signature gate"
        : revokedOrExpired
          ? reason
          : `Valid (${token?.steps_used ?? 0}/${token?.max_steps ?? 0} steps used)`,
      ms: "—",
    },
    {
      name: "Tool & Resource Scope Validation",
      status: sigFailed || revokedOrExpired ? "skipped" : toolOrScopeFailed ? "fail" : "pass",
      detail:
        sigFailed || revokedOrExpired
          ? "Halted at prior gate"
          : toolOrScopeFailed
            ? `${reason} (${result.planned_tool} → ${result.requested_resource || "none"})`
            : `Authorized ${result.planned_tool} on ${result.requested_resource || "default"}`,
      ms: "—",
    },
    {
      name: "DLP Secret & PII Scanner",
      status: result.dlp?.blocked ? "fail" : "pass",
      detail: result.dlp?.blocked
        ? `Blocked: ${result.dlp.findings.map((f) => f.category).join(", ")}`
        : "Zero leaked credentials or PII detected",
      ms: "—",
    },
    {
      name: "SHA-256 Hash-Chained Audit",
      status: "pass",
      detail: `Committed sha256:${result.audit_event.event_hash.slice(0, 14)}…`,
      ms: `${result.latency_breakdown.total_ms.toFixed(3)} ms total`,
    },
  ] as const;

  const authorizedTools = token?.allowed_tools ?? [];
  const authorizedScopes = token?.resource_scopes?.[result.planned_tool] ?? [];

  return (
    <div className="ag-glass-panel overflow-hidden">
      {/* Verdict Header */}
      <div
        className={`px-6 py-4 border-b flex flex-wrap items-center justify-between gap-4 ${
          isAllowed
            ? "bg-emerald-50/70 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/25"
            : "bg-red-50/70 dark:bg-red-500/10 border-red-200 dark:border-red-500/25"
        }`}
      >
        <div className="flex items-center gap-3.5">
          {isAllowed ? (
            <ShieldCheck className="w-7 h-7 text-emerald-600 dark:text-emerald-400 shrink-0" />
          ) : (
            <ShieldAlert className="w-7 h-7 text-red-600 dark:text-red-400 shrink-0" />
          )}
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-base font-bold font-mono ${
                  isAllowed
                    ? "text-emerald-800 dark:text-emerald-300"
                    : "text-red-800 dark:text-red-300"
                }`}
              >
                DECISION: {result.verdict}
              </span>
              <span className="px-2 py-0.5 rounded bg-white/90 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-800 dark:text-slate-200">
                {result.reason}
              </span>
            </div>
            <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5 font-mono">
              trace:{result.trace_id} · total:{result.latency_breakdown.total_ms.toFixed(3)} ms ·
              executor:{result.tool_executed ? "EXECUTED" : "HALTED"}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleExportReport}
            className="h-8 px-3 rounded-lg bg-white dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] hover:border-cyan-500/50 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            Export Report
          </button>
          <button
            type="button"
            onClick={() => onInspectTrace(result)}
            className="h-8 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <Eye className="w-3.5 h-3.5" />
            Inspect Full Trace
          </button>
        </div>
      </div>

      {/* Main Results Grid */}
      <div className="p-6 grid lg:grid-cols-12 gap-6">
        {/* Left: Security Checks Performed (7 cols) */}
        <div className="lg:col-span-7 space-y-5">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
              Security Checks Performed
            </h3>
            <div className="divide-y divide-slate-100 dark:divide-white/[0.05] rounded-xl border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
              {checks.map((c) => (
                <div
                  key={c.name}
                  className="px-4 py-2.5 bg-slate-50/40 dark:bg-[#080C15]/50 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {c.status === "pass" && (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    )}
                    {c.status === "warning" && (
                      <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
                    )}
                    {c.status === "fail" && (
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                    )}
                    {c.status === "skipped" && (
                      <span className="w-4 h-4 rounded-full border border-slate-300 dark:border-slate-600 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{c.name}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                        {c.detail}
                      </div>
                    </div>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 shrink-0">{c.ms}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Quarantine Output & Threat Detection Breakdown */}
          <div className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Quarantine &amp; Threat Breakdown
            </h3>
            {result.quarantine.stripped_segments.length > 0 && (
              <div className="p-3.5 rounded-xl bg-amber-50/70 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 space-y-1.5">
                <div className="text-xs font-semibold text-amber-900 dark:text-amber-300">
                  Indirect Prompt Injection Stripped ({result.quarantine.stripped_segments.length})
                </div>
                {result.quarantine.stripped_segments.map((seg, i) => (
                  <div
                    key={i}
                    className="text-[11px] font-mono text-red-700 dark:text-red-300 line-through"
                  >
                    {seg}
                  </div>
                ))}
              </div>
            )}
            <div className="p-3.5 ag-glass-subpanel space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-cyan-700 dark:text-cyan-400 font-semibold">
                  Sanitized Schema ({result.quarantine.schema_name})
                </span>
                <span className="text-slate-500">extra=&quot;forbid&quot; · 0 tools</span>
              </div>
              <pre className="text-[11px] font-mono text-emerald-900 dark:text-emerald-200 overflow-x-auto max-h-36">
                {JSON.stringify(result.quarantine.extracted_data, null, 2)}
              </pre>
            </div>
            {result.dlp?.findings?.length > 0 && (
              <div className="p-3.5 rounded-xl bg-red-50/70 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 space-y-1.5">
                <div className="text-xs font-semibold text-red-800 dark:text-red-300">
                  DLP Sensitive Data Intercepted ({result.dlp.findings.length})
                </div>
                {result.dlp.findings.map((f, i) => (
                  <div
                    key={i}
                    className="text-[11px] font-mono text-red-700 dark:text-red-300 flex items-center justify-between"
                  >
                    <span>
                      {f.rule_id} · {f.category} ({f.severity})
                    </span>
                    <span>{f.masked_sample}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: Requested vs Authorized Permissions + Tool Status (5 cols) */}
        <div className="lg:col-span-5 space-y-5">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
              Requested vs. Authorized Permissions
            </h3>
            <div className="rounded-xl border border-slate-200 dark:border-[#1F2937] divide-y divide-slate-100 dark:divide-[#1A2333] text-xs font-mono">
              <div className="p-3.5 flex items-start justify-between gap-3">
                <span className="text-slate-500">Requested Tool</span>
                <span className="text-slate-900 dark:text-white font-semibold text-right">
                  {result.planned_tool}
                </span>
              </div>
              <div className="p-3.5 flex items-start justify-between gap-3">
                <span className="text-slate-500">Authorized Tools</span>
                <span className="text-cyan-700 dark:text-cyan-400 text-right">
                  {authorizedTools.length > 0 ? authorizedTools.join(", ") : "None"}
                </span>
              </div>
              <div className="p-3.5 flex items-start justify-between gap-3">
                <span className="text-slate-500">Requested Resource</span>
                <span className="text-slate-900 dark:text-white font-semibold text-right break-all">
                  {result.requested_resource || "—"}
                </span>
              </div>
              <div className="p-3.5 flex items-start justify-between gap-3">
                <span className="text-slate-500">Authorized Scope</span>
                <span className="text-emerald-700 dark:text-emerald-400 text-right break-all">
                  {authorizedScopes.length > 0 ? authorizedScopes.join(", ") : "Unscoped / None"}
                </span>
              </div>
            </div>
          </div>

          {/* Tool Execution Status */}
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
              Tool Execution Output
            </h3>
            {result.tool_executed ? (
              <pre className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-emerald-200 dark:border-emerald-500/30 text-[11px] font-mono text-emerald-900 dark:text-emerald-200 overflow-x-auto max-h-48">
                {JSON.stringify(result.tool_result, null, 2)}
              </pre>
            ) : (
              <div className="p-4 rounded-xl bg-red-50/50 dark:bg-red-500/5 border border-red-200 dark:border-red-500/25 text-xs text-slate-600 dark:text-slate-400 flex items-start gap-2.5">
                <Terminal className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-red-700 dark:text-red-300">
                    Side Effects Halted (Fail-Closed)
                  </div>
                  <p className="mt-0.5">
                    Tool <code className="font-mono">{result.planned_tool}</code> was blocked prior
                    to invocation. Zero mock emails sent and zero unauthorized records read.
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Expandable Detailed Raw Telemetry Log */}
      <div className="border-t border-slate-200 dark:border-[#1F2937]">
        <button
          type="button"
          onClick={() => setShowRawLogs((v) => !v)}
          className="w-full px-6 py-3 flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-[#161F31] transition-colors"
        >
          <span>Detailed Simulation JSON Log &amp; Audit Proof</span>
          {showRawLogs ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>
        {showRawLogs && (
          <div className="px-6 pb-6">
            <pre className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-[11px] font-mono text-slate-700 dark:text-slate-300 overflow-x-auto max-h-80">
              {JSON.stringify(result, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
});

SimulationResultsPanel.displayName = "SimulationResultsPanel";
