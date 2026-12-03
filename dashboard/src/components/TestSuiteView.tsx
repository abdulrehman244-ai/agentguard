import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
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

const SECURITY_CONTROLS = [
  {
    id: "llm01",
    threat: "OWASP LLM01 · Prompt Injection",
    control: "Zero-tool QuarantineParser + Pydantic extra='forbid'",
    pillar: "Integrity",
    module: "agentguard/quarantine.py · agentguard/schemas.py",
    detail:
      "Untrusted external inputs are stripped of imperative overrides without binding any tool definitions or capability tokens, then parsed into strict Pydantic models that reject unknown fields.",
  },
  {
    id: "llm02",
    threat: "OWASP LLM02 · Sensitive Data Leak",
    control: "DLP Secret Guard (API keys, PEM, JWT, SSN, Luhn CC)",
    pillar: "Confidentiality",
    module: "agentguard/dlp.py",
    detail:
      "All outbound tool arguments are scanned before execution across 5 high-signal secret/PII detectors. Matching payloads fail closed and only masked samples enter the audit log.",
  },
  {
    id: "llm06",
    threat: "OWASP LLM06 · Excessive Agency",
    control: "Ed25519 Capability Tokens + Monotonic Attenuation",
    pillar: "Least Privilege",
    module: "agentguard/tokens.py",
    detail:
      "Sub-agent delegation can strictly narrow allowed_tools, resource_scopes, max_steps, and expires_at. Any attempt to widen parent permissions raises PrivilegeEscalationError (HTTP 403).",
  },
  {
    id: "stride-spoof",
    threat: "STRIDE · Spoofing & Replay",
    control: "Asymmetric Ed25519 + TTL + Replay-Proof Step Counter",
    pillar: "Authentication",
    module: "agentguard/tokens.py",
    detail:
      "Tokens are signed with Ed25519 asymmetric keys and verified with the public key alongside TTL expiration, cascading kill-switch revocation, and monotonic step budgets.",
  },
  {
    id: "stride-repud",
    threat: "STRIDE · Repudiation",
    control: "SHA-256 Hash-Chained Append-Only Audit Ledger",
    pillar: "Non-Repudiation",
    module: "agentguard/audit.py",
    detail:
      "Every proxy decision commits event_hash = SHA-256(prev_hash || canonical_event), allowing instant cryptographic verification that no historical record has been altered.",
  },
  {
    id: "stride-auth",
    threat: "STRIDE · Brute-Force & Hijack",
    control: "scrypt Hashing + 429 Lockout + Server Logout Revocation",
    pillar: "Access Control",
    module: "api/auth.py · api/main.py",
    detail:
      "Operator credentials use salted scrypt hashing with constant-time comparison, 5-attempt/60s HTTP 429 lockout, defensive security headers, and server-side jti revocation on sign out.",
  },
];

export const TestSuiteView: React.FC<TestSuiteViewProps> = React.memo(({ refreshSignal, notify }) => {
  const [suite, setSuite] = useState<SecuritySuiteResponse | null>(null);
  const [revealedCount, setRevealedCount] = useState<number>(0);
  const [expandedAssertionId, setExpandedAssertionId] = useState<string | null>(null);
  const [selectedControlId, setSelectedControlId] = useState<string | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSnapshot | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>("All");
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const revealTimersRef = useRef<number[]>([]);

  const clearRevealTimers = () => {
    for (const id of revealTimersRef.current) {
      window.clearTimeout(id);
    }
    revealTimersRef.current = [];
  };

  useEffect(() => () => clearRevealTimers(), []);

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
    clearRevealTimers();
    setRunning(true);
    setProgress(10);
    setRevealedCount(0);
    setExpandedAssertionId(null);
    setCategoryFilter("All");
    try {
      const res = await api.runSecuritySuite();
      setSuite(res);
      await loadSandbox();

      // Smoothly step through each of the 9 real assertions so pass/fail results animate clearly
      const total = res.assertions.length;
      res.assertions.forEach((_, idx) => {
        const t = window.setTimeout(() => {
          const next = idx + 1;
          setRevealedCount(next);
          setProgress(Math.round((next / Math.max(1, total)) * 100));
          if (next === total) {
            setRunning(false);
            notify(
              res.all_passed
                ? "All Security Invariants Passed"
                : "Security Assertion Failures Detected",
              res.all_passed ? "success" : "error",
              `${res.passed}/${res.total} assertions passed against isolated proxy.`
            );
          }
        }, (idx + 1) * 75);
        revealTimersRef.current.push(t);
      });
      if (total === 0) {
        setProgress(100);
        setRunning(false);
      }
    } catch (err) {
      setRunning(false);
      notify(
        "Test suite execution failed",
        "error",
        err instanceof Error ? err.message : "Backend unreachable."
      );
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
    const base =
      categoryFilter === "All"
        ? suite.assertions
        : suite.assertions.filter((a) => a.category === categoryFilter);
    return base;
  }, [suite, categoryFilter]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Automated Security Test Suite
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Execute live cryptographic, quarantine, DLP, revocation, and hash-chain assertions
            against an isolated{" "}
            <code className="font-mono text-cyan-700 dark:text-cyan-400">AgentGuardProxy</code>.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {suite && !running && (
            <button
              type="button"
              onClick={handleExportReport}
              className="h-9 px-3.5 rounded-lg bg-white/80 dark:bg-[#0F172A]/70 backdrop-blur border border-slate-200/80 dark:border-white/[0.08] hover:border-cyan-500/50 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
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
            {running
              ? `Verifying ${revealedCount}/${suite?.total ?? 9} Invariants...`
              : "Run Security Suite"}
          </button>
        </div>
      </div>

      {/* Live Suite Execution & Expandable Results Card */}
      <div className="ag-glass-panel p-6 space-y-5">
        {running && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono text-cyan-700 dark:text-cyan-400">
              <span>
                Stepping through isolated security invariants ({revealedCount}/{suite?.total ?? 9})
              </span>
              <span>{progress}%</span>
            </div>
            <div className="h-2 rounded-full bg-slate-100 dark:bg-[#080C15] overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 to-emerald-500 transition-all duration-150"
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
                  running
                    ? "bg-cyan-50 dark:bg-cyan-500/10 border-cyan-200 dark:border-cyan-500/30 text-cyan-800 dark:text-cyan-300"
                    : suite.all_passed
                      ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                      : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
                }`}
              >
                {running ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldCheck className="w-4 h-4" />
                )}
                {running
                  ? `CHECKING ${revealedCount}/${suite.total} SECURITY INVARIANTS...`
                  : `${suite.passed}/${suite.total} ASSERTIONS PASSED · ${
                      suite.all_passed ? "ZERO REGRESSIONS" : `${suite.failed} FAILED`
                    }`}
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
                        : "bg-slate-100 dark:bg-white/[0.04] border border-transparent dark:border-white/[0.06] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Assertion Grid with Step-Through Reveal & Expandable Details */}
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-3.5">
              {filteredAssertions.map((item) => {
                const origIndex = suite.assertions.findIndex((a) => a.id === item.id);
                const isRevealed = origIndex < revealedCount;
                const isExpanded = expandedAssertionId === item.id;

                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() =>
                      isRevealed && setExpandedAssertionId(isExpanded ? null : item.id)
                    }
                    aria-expanded={isExpanded}
                    className={`text-left p-4 ag-glass-subpanel flex flex-col justify-between gap-3 transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                      isRevealed
                        ? isExpanded
                          ? "border-cyan-500/45 dark:border-cyan-400/35"
                          : "hover:border-cyan-500/35"
                        : "opacity-45"
                    }`}
                  >
                    <div className="w-full flex items-start justify-between gap-2">
                      <div className="flex items-start gap-2">
                        {!isRevealed ? (
                          <Loader2 className="w-4 h-4 text-cyan-500 animate-spin shrink-0 mt-0.5" />
                        ) : item.passed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                        )}
                        <div className="text-xs font-semibold text-slate-900 dark:text-white leading-snug">
                          {item.name}
                        </div>
                      </div>
                      <span className="text-[10px] font-mono text-slate-500 shrink-0">
                        {isRevealed ? `${item.latency_ms.toFixed(2)} ms` : "…"}
                      </span>
                    </div>

                    <div className="w-full space-y-1 text-[11px] font-mono">
                      <div className="text-slate-500 truncate">
                        Expected:{" "}
                        <span className="text-slate-700 dark:text-slate-300">{item.expected}</span>
                      </div>
                      <div className="text-cyan-700 dark:text-cyan-400 truncate">
                        Actual: {isRevealed ? item.actual : "Running..."}
                      </div>
                    </div>

                    {isExpanded && isRevealed && (
                      <div className="w-full pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] text-[11px] font-mono space-y-1 text-slate-600 dark:text-slate-300">
                        <div>
                          <span className="text-slate-500">Assertion ID:</span> {item.id}
                        </div>
                        <div className="break-words">
                          <span className="text-slate-500">Verified Output:</span> {item.actual}
                        </div>
                      </div>
                    )}

                    <div className="w-full pt-2 border-t border-slate-200/70 dark:border-white/[0.06] flex items-center justify-between text-[10px] font-mono">
                      <span className="text-slate-500">{item.category}</span>
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className={
                            !isRevealed
                              ? "text-cyan-600 dark:text-cyan-400"
                              : item.passed
                                ? "text-emerald-700 dark:text-emerald-400 font-semibold"
                                : "text-red-600 dark:text-red-400 font-semibold"
                          }
                        >
                          {!isRevealed ? "PENDING" : item.passed ? "PASS" : "FAIL"}
                        </span>
                        {isRevealed &&
                          (isExpanded ? (
                            <ChevronUp className="w-3 h-3 text-slate-400" />
                          ) : (
                            <ChevronDown className="w-3 h-3 text-slate-400" />
                          ))}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ) : (
          <EmptyState
            icon={<ShieldCheck className="w-5 h-5" />}
            title="Ready to verify 9 live security invariants"
            description="Click 'Run Security Suite' to step through end-to-end assertions for Prompt Injection, Scope Escalation, Token Replay, DLP Secret Guard, Ed25519 Tamper Rejection, Monotonic Attenuation, Cascading Revocation, and SHA-256 Hash-Chain Verification."
          />
        )}
      </div>

      {/* Interactive STRIDE & OWASP LLM Controls Matrix */}
      <div className="ag-glass-panel p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Information Security Controls Matrix (STRIDE &amp; OWASP LLM Top 10)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Click any security control to inspect its pure-Python SDK module and enforcement
              mechanism
            </p>
          </div>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          {SECURITY_CONTROLS.map((item) => {
            const isSelected = selectedControlId === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedControlId(isSelected ? null : item.id)}
                aria-expanded={isSelected}
                className={`text-left p-3.5 ag-glass-subpanel space-y-1.5 transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                  isSelected
                    ? "border-cyan-500/45 dark:border-cyan-400/35"
                    : "hover:border-cyan-500/35"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-cyan-700 dark:text-cyan-400">
                    {item.threat}
                  </span>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 shrink-0">
                    {item.pillar}
                  </span>
                </div>
                <div className="text-slate-600 dark:text-slate-300">{item.control}</div>
                {isSelected && (
                  <div className="pt-2 mt-1.5 border-t border-slate-200/70 dark:border-white/[0.06] space-y-1.5">
                    <div className="text-[10px] font-mono text-cyan-700 dark:text-cyan-300">
                      SDK: {item.module}
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      {item.detail}
                    </p>
                  </div>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Mock Tool Sandbox Inspector */}
      <div className="grid lg:grid-cols-2 gap-6">
        <div className="ag-glass-panel p-6 space-y-3">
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
              className="h-8 w-8 rounded-lg bg-slate-50 dark:bg-white/[0.04] border border-slate-200 dark:border-white/[0.08] flex items-center justify-center text-slate-500 hover:text-slate-900 dark:hover:text-white transition-colors"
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
                  className="p-3 ag-glass-subpanel text-xs font-mono space-y-1"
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
            <div className="p-5 rounded-lg bg-emerald-50/60 dark:bg-[#080C15]/70 border border-emerald-200 dark:border-emerald-500/20 text-center text-xs font-mono text-emerald-700 dark:text-emerald-400">
              0 outbound emails logged — zero data exfiltration confirmed.
            </div>
          )}
        </div>

        <div className="ag-glass-panel p-6 space-y-3">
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
                className="p-3 ag-glass-subpanel flex items-center justify-between text-xs font-mono"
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
});

TestSuiteView.displayName = "TestSuiteView";
