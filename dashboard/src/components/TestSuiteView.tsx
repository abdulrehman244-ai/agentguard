import React, { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Database,
  Download,
  Loader2,
  Mail,
  Play,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api, SandboxSnapshot, SecuritySuiteResponse } from "../api";
import { EmptyState, ToastVariant } from "./ui";

interface TestSuiteViewProps {
  refreshSignal: number;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

export const TestSuiteView: React.FC<TestSuiteViewProps> = ({ refreshSignal, notify }) => {
  const [suite, setSuite] = useState<SecuritySuiteResponse | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSnapshot | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>("All");
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState(0);

  const loadSandbox = async () => {
    try {
      const snap = await api.sandbox();
      setSandbox(snap);
    } catch {
      // ignore transient
    }
  };

  useEffect(() => {
    loadSandbox();
  }, [refreshSignal]);

  const handleRunSuite = async () => {
    setRunning(true);
    setProgress(15);
    try {
      const timer = window.setInterval(() => {
        setProgress((p) => (p < 85 ? p + 15 : p));
      }, 90);
      const res = await api.runSecuritySuite();
      window.clearInterval(timer);
      setProgress(100);
      setSuite(res);
      await loadSandbox();
      notify(
        res.all_passed ? "All Security Invariants Passed" : "Security Assertion Failures Detected",
        res.all_passed ? "success" : "error",
        `${res.passed}/${res.total} assertions passed against isolated proxy.`
      );
    } catch (err) {
      notify(
        "Test suite execution failed",
        "error",
        err instanceof Error ? err.message : "Backend unreachable."
      );
    } finally {
      setRunning(false);
    }
  };

  const handleExportReport = () => {
    if (!suite) return;
    const blob = new Blob([JSON.stringify(suite, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `agentguard-security-suite-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify("Security test report exported", "success", "Downloaded JSON summary report.");
  };

  const categories = useMemo(() => {
    if (!suite) return ["All"];
    const unique = Array.from(new Set(suite.assertions.map((a) => a.category)));
    return ["All", ...unique];
  }, [suite]);

  const filteredAssertions = useMemo(() => {
    if (!suite) return [];
    return categoryFilter === "All"
      ? suite.assertions
      : suite.assertions.filter((a) => a.category === categoryFilter);
  }, [suite, categoryFilter]);

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Automated Security Test Suite
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Execute live cryptographic, quarantine, DLP, revocation, and hash-chain assertions
            against an isolated <code className="font-mono text-cyan-700 dark:text-cyan-400">AgentGuardProxy</code>.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {suite && (
            <button
              type="button"
              onClick={handleExportReport}
              className="h-9 px-3.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] hover:border-cyan-500/50 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              Export Report
            </button>
          )}
          <button
            type="button"
            disabled={running}
            onClick={handleRunSuite}
            className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-xs inline-flex items-center gap-2 transition-colors disabled:opacity-60"
          >
            {running ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5 fill-current" />
            )}
            {running ? "Executing 9 Assertions..." : "Run Security Suite"}
          </button>
        </div>
      </div>

      {/* Live Suite Execution & Results Card */}
      <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-5">
        {running && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono text-cyan-700 dark:text-cyan-400">
              <span>Running isolated security assertions...</span>
              <span>{progress}%</span>
            </div>
            <div className="h-2 rounded-full bg-slate-100 dark:bg-[#0B0F19] overflow-hidden">
              <div
                className="h-full bg-cyan-500 transition-all duration-150"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}

        {suite ? (
          <div className="space-y-5">
            {/* Summary Banner + Category Filters */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div
                className={`px-3.5 py-2 rounded-lg border text-xs font-mono font-semibold inline-flex items-center gap-2 ${
                  suite.all_passed
                    ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                    : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
                }`}
              >
                <ShieldCheck className="w-4 h-4" />
                {suite.passed}/{suite.total} ASSERTIONS PASSED ·{" "}
                {suite.all_passed ? "ZERO REGRESSIONS" : `${suite.failed} FAILED`}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={`h-7 px-2.5 rounded-md text-xs font-medium transition-colors ${
                      categoryFilter === cat
                        ? "bg-cyan-600 dark:bg-cyan-500 text-white dark:text-[#0B0F19]"
                        : "bg-slate-100 dark:bg-[#0B0F19] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Assertion Grid */}
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-3.5">
              {filteredAssertions.map((item) => (
                <div
                  key={item.id}
                  className="p-4 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex flex-col justify-between gap-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      {item.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                      )}
                      <div className="text-xs font-semibold text-slate-900 dark:text-white leading-snug">
                        {item.name}
                      </div>
                    </div>
                    <span className="text-[10px] font-mono text-slate-500 shrink-0">
                      {item.latency_ms.toFixed(2)} ms
                    </span>
                  </div>

                  <div className="space-y-1 text-[11px] font-mono">
                    <div className="text-slate-500">
                      Expected: <span className="text-slate-700 dark:text-slate-300">{item.expected}</span>
                    </div>
                    <div className="text-cyan-700 dark:text-cyan-400">Actual: {item.actual}</div>
                  </div>

                  <div className="pt-2 border-t border-slate-200/70 dark:border-[#1A2333] flex items-center justify-between text-[10px] font-mono">
                    <span className="text-slate-500">{item.category}</span>
                    <span
                      className={
                        item.passed
                          ? "text-emerald-700 dark:text-emerald-400 font-semibold"
                          : "text-red-600 dark:text-red-400 font-semibold"
                      }
                    >
                      {item.passed ? "PASS" : "FAIL"}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <EmptyState
            icon={<ShieldCheck className="w-5 h-5" />}
            title="Ready to verify 9 live security invariants"
            description="Click 'Run Security Suite' to execute end-to-end assertions for Prompt Injection, Scope Escalation, Token Replay, DLP Secret Guard, Ed25519 Tamper Rejection, Monotonic Attenuation, Cascading Revocation, and SHA-256 Hash-Chain Verification."
          />
        )}
      </div>

      {/* STRIDE & OWASP LLM Controls Matrix */}
      <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Information Security Controls Matrix (STRIDE &amp; OWASP LLM Top 10)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Formal security controls implemented inside the pure-Python core SDK
          </p>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          {[
            {
              threat: "OWASP LLM01 · Prompt Injection",
              control: "Zero-tool QuarantineParser + Pydantic extra='forbid'",
              pillar: "Integrity",
            },
            {
              threat: "OWASP LLM02 · Sensitive Data Leak",
              control: "DLP Secret Guard (API keys, PEM, JWT, SSN, Luhn CC)",
              pillar: "Confidentiality",
            },
            {
              threat: "OWASP LLM06 · Excessive Agency",
              control: "Ed25519 Capability Tokens + Monotonic Attenuation",
              pillar: "Least Privilege",
            },
            {
              threat: "STRIDE · Spoofing & Replay",
              control: "Asymmetric Ed25519 + TTL + Replay-Proof Step Counter",
              pillar: "Authentication",
            },
            {
              threat: "STRIDE · Repudiation",
              control: "SHA-256 Hash-Chained Append-Only Audit Ledger",
              pillar: "Non-Repudiation",
            },
            {
              threat: "STRIDE · Brute-Force & Hijack",
              control: "scrypt Hashing + 429 Lockout + Server Logout Revocation",
              pillar: "Access Control",
            },
          ].map((item) => (
            <div
              key={item.threat}
              className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-semibold text-cyan-700 dark:text-cyan-400">
                  {item.threat}
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">
                  {item.pillar}
                </span>
              </div>
              <div className="text-slate-600 dark:text-slate-300">{item.control}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Mock Tool Sandbox Inspector */}
      <div className="grid lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Mock Outbound Email Sink
              </h2>
            </div>
            <button
              type="button"
              onClick={loadSandbox}
              className="h-8 w-8 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex items-center justify-center text-slate-500 hover:text-slate-900 dark:hover:text-white"
              aria-label="Refresh sandbox"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Zero real emails ever leave this host. Blocked exfiltration attempts never appear here.
          </p>

          {sandbox && sandbox.sent_emails.length > 0 ? (
            <div className="space-y-2 max-h-60 overflow-y-auto">
              {sandbox.sent_emails.map((mail) => (
                <div
                  key={mail.email_id}
                  className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono space-y-1"
                >
                  <div className="flex items-center justify-between text-emerald-700 dark:text-emerald-400">
                    <span>To: {mail.to}</span>
                    <span className="text-[10px] text-slate-500">{mail.email_id}</span>
                  </div>
                  <div className="text-slate-900 dark:text-slate-200">{mail.subject}</div>
                  <div className="text-[11px] text-slate-500 truncate">{mail.body}</div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-5 rounded-lg bg-emerald-50/60 dark:bg-[#0B0F19] border border-emerald-200 dark:border-emerald-500/20 text-center text-xs font-mono text-emerald-700 dark:text-emerald-400">
              0 outbound emails logged — zero data exfiltration confirmed.
            </div>
          )}
        </div>

        <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-6 space-y-3">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Protected Customer Records
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Offline mock customer order records protected by{" "}
            <code className="font-mono text-cyan-700 dark:text-cyan-400">query_orders</code> scopes.
          </p>

          <div className="space-y-2">
            {sandbox?.protected_customers.map((cust) => (
              <div
                key={cust.customer_id}
                className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-xs font-mono"
              >
                <div>
                  <div className="text-slate-900 dark:text-white font-semibold">
                    {cust.customer_id}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {cust.order_count} order(s) · Tier:{" "}
                    <span
                      className={
                        cust.tier === "enterprise_vip"
                          ? "text-amber-700 dark:text-amber-400 font-semibold"
                          : "text-slate-700 dark:text-slate-300"
                      }
                    >
                      {cust.tier}
                    </span>
                  </div>
                </div>
                <div className="text-emerald-700 dark:text-emerald-400 font-semibold">
                  ${cust.total_value_usd.toLocaleString("en-US", { minimumFractionDigits: 2 })}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
