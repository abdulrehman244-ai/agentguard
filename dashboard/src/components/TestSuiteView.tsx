import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  Mail,
  Play,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api, SandboxSnapshot, SecuritySuiteResponse } from "../api";

interface TestSuiteViewProps {
  refreshSignal: number;
}

export const TestSuiteView: React.FC<TestSuiteViewProps> = ({ refreshSignal }) => {
  const [suite, setSuite] = useState<SecuritySuiteResponse | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSnapshot | null>(null);
  const [running, setRunning] = useState(false);

  const loadSandbox = async () => {
    const snap = await api.sandbox();
    setSandbox(snap);
  };

  useEffect(() => {
    loadSandbox();
  }, [refreshSignal]);

  const handleRunSuite = async () => {
    setRunning(true);
    try {
      const res = await api.runSecuritySuite();
      setSuite(res);
      await loadSandbox();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live Automated Security Test Runner */}
      <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-4 shadow-sm dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <ShieldCheck className="w-6 h-6 text-emerald-600 dark:text-emerald-400" />
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Live Security Invariant Test Runner
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Executes 9 deterministic InfoSec assertions (STRIDE, DLP, Kill-Switch &amp; SHA-256
                Chain) against an isolated{" "}
                <code className="text-cyan-700 dark:text-cyan-300">AgentGuardProxy</code> instance
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={handleRunSuite}
            className="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-[#0B0F19] font-semibold text-xs flex items-center gap-2 transition disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            {running ? "Running Assertions..." : "Run All Security Assertions"}
          </button>
        </div>

        {suite ? (
          <div className="space-y-3">
            <div
              className={`p-3 rounded-xl border text-xs font-mono flex items-center justify-between ${
                suite.all_passed
                  ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/35 text-emerald-800 dark:text-emerald-300"
                  : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
              }`}
            >
              <span>
                SUITE STATUS: {suite.passed}/{suite.total} ASSERTIONS PASSED
              </span>
              <span>{suite.all_passed ? "ZERO REGRESSIONS" : "FAILURES DETECTED"}</span>
            </div>

            <div className="grid md:grid-cols-2 gap-3">
              {suite.assertions.map((item) => (
                <div
                  key={item.id}
                  className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex items-start justify-between gap-3"
                >
                  <div className="flex items-start gap-2.5">
                    {item.passed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                    )}
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-white">
                        {item.name}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1">
                        Expected:{" "}
                        <span className="text-slate-700 dark:text-slate-300">{item.expected}</span>
                      </div>
                      <div className="text-[11px] font-mono text-cyan-700 dark:text-cyan-300">
                        Actual: {item.actual}
                      </div>
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] text-slate-500 dark:text-slate-400">
                      {item.category}
                    </span>
                    <div className="text-[11px] font-mono text-slate-500 mt-1">
                      {item.latency_ms.toFixed(3)} ms
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="p-6 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-dashed border-slate-300 dark:border-[#1F2937] text-center text-xs text-slate-500 font-mono">
            Click <strong>Run All Security Assertions</strong> to verify quarantine stripping,
            Ed25519 tamper rejection, scope isolation, and monotonic attenuation live.
          </div>
        )}
      </div>

      {/* STRIDE & OWASP LLM Top 10 Coverage Matrix */}
      <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-3 shadow-sm dark:shadow-none">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Information Security Controls Matrix (STRIDE &amp; OWASP LLM Top 10)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Active cryptographic &amp; structural mitigations enforced by AgentGuard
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
              threat: "STRIDE · Brute-Force & Session Hijack",
              control: "scrypt Hashing + 429 Lockout + Server Logout Revocation",
              pillar: "Access Control",
            },
          ].map((item) => (
            <div
              key={item.threat}
              className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] space-y-1"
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
        {/* Outbound Email Sink */}
        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-3 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Mock Outbound Email Sink
              </h3>
            </div>
            <button
              type="button"
              onClick={loadSandbox}
              className="p-1.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
              aria-label="Refresh sandbox"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Zero real emails are ever sent. Blocked exfiltration attempts never appear here.
          </p>

          {sandbox && sandbox.sent_emails.length > 0 ? (
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {sandbox.sent_emails.map((mail) => (
                <div
                  key={mail.email_id}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono space-y-1"
                >
                  <div className="flex items-center justify-between text-emerald-700 dark:text-emerald-300">
                    <span>To: {mail.to}</span>
                    <span className="text-[10px] text-slate-500">{mail.email_id}</span>
                  </div>
                  <div className="text-slate-900 dark:text-slate-200">{mail.subject}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {mail.body}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-6 rounded-xl bg-emerald-50/70 dark:bg-[#0B0F19] border border-emerald-200 dark:border-emerald-500/20 text-center text-xs font-mono text-emerald-700 dark:text-emerald-400">
              0 outbound emails logged — zero data exfiltration confirmed.
            </div>
          )}
        </div>

        {/* Protected Customer Records */}
        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-3 shadow-sm dark:shadow-none">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Protected Mock Order Records
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Resource-scoped customer vaults gated by{" "}
            <code className="text-cyan-700 dark:text-cyan-300">query_orders</code> capability
            claims.
          </p>

          <div className="space-y-2">
            {sandbox?.protected_customers.map((cust) => (
              <div
                key={cust.customer_id}
                className="p-3 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-xs font-mono"
              >
                <div>
                  <div className="text-slate-900 dark:text-white font-semibold">
                    {cust.customer_id}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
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
