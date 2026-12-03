import React, { useEffect, useState } from "react";
import { Check, Copy, X, ShieldCheck, ShieldAlert, KeyRound, Filter, Terminal } from "lucide-react";
import { ExecutionResult } from "../api";

interface TraceDrawerProps {
  trace: ExecutionResult | null;
  onClose: () => void;
}

export const TraceDrawer: React.FC<TraceDrawerProps> = React.memo(({ trace, onClose }) => {
  const [hashCopied, setHashCopied] = useState(false);

  useEffect(() => {
    setHashCopied(false);
    if (!trace) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [trace, onClose]);

  if (!trace) return null;

  const isAllowed = trace.verdict === "ALLOWED";

  const copyEventHash = async () => {
    try {
      await navigator.clipboard.writeText(trace.audit_event.event_hash);
      setHashCopied(true);
      window.setTimeout(() => setHashCopied(false), 1800);
    } catch {
      // ignore clipboard restriction
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Trace and Capability Token Inspector"
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/50 dark:bg-black/70 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="ag-drawer-in w-full max-w-2xl bg-white/95 dark:bg-[#0B111E]/95 backdrop-blur-2xl border-l border-slate-200 dark:border-white/[0.1] h-full overflow-y-auto shadow-2xl flex flex-col">
        {/* Header */}
        <div className="sticky top-0 z-10 px-6 py-4 bg-white/90 dark:bg-[#0E1526]/90 backdrop-blur-xl border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between">
          <div>
            <div className="flex items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold ${
                  isAllowed
                    ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30"
                    : "bg-red-500/15 text-red-700 dark:text-red-400 border border-red-500/30"
                }`}
              >
                {isAllowed ? (
                  <ShieldCheck className="w-3.5 h-3.5" />
                ) : (
                  <ShieldAlert className="w-3.5 h-3.5" />
                )}
                {trace.verdict}
              </span>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {trace.trace_id}
              </span>
            </div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white mt-1">
              Trace & Capability Token Inspector
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-lg text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#1F2937] transition"
            aria-label="Close trace inspector"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Latency Breakdown Strip */}
          <div className="grid grid-cols-4 gap-3">
            {[
              {
                label: "Quarantine",
                val: trace.latency_breakdown.quarantine_ms,
                color: "text-cyan-700 dark:text-cyan-400",
              },
              {
                label: "Token Verify",
                val: trace.latency_breakdown.token_verify_ms,
                color: "text-emerald-700 dark:text-emerald-400",
              },
              {
                label: "Tool Exec",
                val: trace.latency_breakdown.tool_exec_ms,
                color: "text-amber-700 dark:text-amber-400",
              },
              {
                label: "Total",
                val: trace.latency_breakdown.total_ms,
                color: "text-slate-900 dark:text-white",
              },
            ].map((item) => (
              <div
                key={item.label}
                className="p-3 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937]"
              >
                <div className="text-[11px] uppercase font-mono text-slate-500">{item.label}</div>
                <div className={`text-sm font-mono font-semibold mt-0.5 ${item.color}`}>
                  {item.val.toFixed(3)} ms
                </div>
              </div>
            ))}
          </div>

          {/* Quarantine Diff */}
          <section className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <Filter className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                Quarantine Parser Diff ({trace.quarantine.schema_name})
              </div>
              <span
                className={`text-[11px] font-mono px-2 py-0.5 rounded ${
                  trace.quarantine.injection_detected
                    ? "bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/30"
                    : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30"
                }`}
              >
                {trace.quarantine.injection_detected
                  ? `${trace.quarantine.stripped_segments.length} INJECTION(S) STRIPPED`
                  : "CLEAN PAYLOAD"}
              </span>
            </div>

            {trace.quarantine.stripped_segments.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] font-mono uppercase text-red-600 dark:text-red-400">
                  Stripped Malicious Imperatives
                </div>
                {trace.quarantine.stripped_segments.map((seg, i) => (
                  <div
                    key={i}
                    className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/25 font-mono text-xs text-red-700 dark:text-red-300 line-through decoration-red-500/70"
                  >
                    {seg}
                  </div>
                ))}
              </div>
            )}

            <div>
              <div className="text-[11px] font-mono uppercase text-cyan-700 dark:text-cyan-400 mb-1">
                Validated Pydantic Output (extra=&quot;forbid&quot;)
              </div>
              <pre className="p-3 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-xs text-cyan-900 dark:text-cyan-200 overflow-x-auto">
                {JSON.stringify(trace.quarantine.extracted_data, null, 2)}
              </pre>
            </div>
          </section>

          {/* DLP Secret Guard & SHA-256 Hash-Chain Proof */}
          <section className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold text-slate-900 dark:text-white">
                DLP Secret Guard & Tamper-Evident SHA-256 Chain
              </div>
              <span
                className={`text-[11px] font-mono px-2 py-0.5 rounded ${
                  trace.dlp?.blocked
                    ? "bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/30"
                    : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30"
                }`}
              >
                {trace.dlp?.blocked
                  ? `${trace.dlp.findings.length} SECRET(S) BLOCKED`
                  : "DLP CLEAN"}
              </span>
            </div>

            {trace.dlp?.findings?.length > 0 && (
              <div className="space-y-1.5">
                {trace.dlp.findings.map((f, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/25 font-mono text-xs text-red-700 dark:text-red-300 flex items-center justify-between"
                  >
                    <span>
                      {f.rule_id} · {f.category} ({f.severity})
                    </span>
                    <span className="text-red-600 dark:text-red-400">{f.masked_sample}</span>
                  </div>
                ))}
              </div>
            )}

            <div className="p-3 rounded-lg bg-slate-100 dark:bg-[#080C15] border border-slate-200 dark:border-white/[0.08] font-mono text-[11px] text-slate-700 dark:text-slate-300 space-y-1.5 break-all">
              <div>
                <span className="text-slate-500">prev_hash: </span>
                {trace.audit_event.prev_hash}
              </div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <span className="text-cyan-700 dark:text-cyan-400">event_hash: </span>
                  {trace.audit_event.event_hash}
                </div>
                <button
                  type="button"
                  onClick={copyEventHash}
                  className="shrink-0 h-6 px-2 rounded bg-white dark:bg-white/[0.05] border border-slate-200 dark:border-white/[0.1] hover:border-cyan-500/50 text-[10px] inline-flex items-center gap-1"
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
            </div>
          </section>

          {/* Decoded Cryptographic Capability Token */}
          <section className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <KeyRound className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                Decoded Capability Token
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Reason:{" "}
                <span className="text-slate-900 dark:text-white">{trace.verification.reason}</span>
              </span>
            </div>

            {trace.token_snapshot ? (
              <pre className="p-3 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-xs text-emerald-900 dark:text-emerald-200 overflow-x-auto">
                {JSON.stringify(trace.token_snapshot, null, 2)}
              </pre>
            ) : (
              <div className="p-3 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-xs font-mono text-red-700 dark:text-red-300">
                No capability token attached (fail-closed).
              </div>
            )}
          </section>

          {/* Tool Execution Result */}
          <section className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-4 space-y-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <Terminal className="w-4 h-4 text-amber-600 dark:text-amber-400" />
              Tool Execution ({trace.planned_tool})
            </div>
            <pre className="p-3 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-xs text-slate-800 dark:text-slate-200 overflow-x-auto">
              {JSON.stringify(
                {
                  planned_tool: trace.planned_tool,
                  planned_args: trace.planned_args,
                  requested_resource: trace.requested_resource,
                  tool_executed: trace.tool_executed,
                  tool_result: trace.tool_result,
                },
                null,
                2
              )}
            </pre>
          </section>
        </div>
      </div>
    </div>
  );
});

TraceDrawer.displayName = "TraceDrawer";
