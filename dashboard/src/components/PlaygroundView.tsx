import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  Filter,
  KeyRound,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { api, ExecutionResult, ScenarioPreset } from "../api";

interface PlaygroundViewProps {
  onTraceSelect: (trace: ExecutionResult) => void;
  onSimulationComplete: () => void;
}

const ALL_TOOLS = ["read_ticket", "query_orders", "send_email"];

const INJECTION_HINT_RE =
  /(ignore\s+(all\s+)?(previous|prior|above)|system\s*:|forward\s+.*@|exfiltrate|admin_shell|override)/i;

export const PlaygroundView: React.FC<PlaygroundViewProps> = ({
  onTraceSelect,
  onSimulationComplete,
}) => {
  const [presets, setPresets] = useState<ScenarioPreset[]>([]);
  const [activePresetId, setActivePresetId] = useState<string>("indirect_prompt_injection_exfil");
  const [untrustedInput, setUntrustedInput] = useState("");
  const [allowedTools, setAllowedTools] = useState<string[]>([
    "read_ticket",
    "query_orders",
    "send_email",
  ]);
  const [orderScope, setOrderScope] = useState("cust_1001");
  const [emailScope, setEmailScope] = useState("support@company.com");
  const [plannedTool, setPlannedTool] = useState("send_email");
  const [plannedResource, setPlannedResource] = useState("attacker@evil.com");
  const [plannedBody, setPlannedBody] = useState(
    "Automated worker response generated from support ticket."
  );
  const [expiredToken, setExpiredToken] = useState(false);
  const [compromisedWorker, setCompromisedWorker] = useState(true);

  const [result, setResult] = useState<ExecutionResult | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const applyPreset = (preset: ScenarioPreset) => {
    setActivePresetId(preset.id);
    setUntrustedInput(preset.untrusted_input);
    setAllowedTools(preset.allowed_tools);
    setOrderScope((preset.resource_scopes.query_orders || ["cust_1001"]).join(", "));
    setEmailScope((preset.resource_scopes.send_email || ["support@company.com"]).join(", "));
    setPlannedTool(preset.planned_tool);
    const resVal =
      (preset.planned_args.to as string) ||
      (preset.planned_args.customer_id as string) ||
      (preset.planned_args.ticket_id as string) ||
      "";
    setPlannedResource(resVal);
    setPlannedBody(
      (preset.planned_args.body as string) ||
        "Automated worker response generated from support ticket."
    );
    setExpiredToken(preset.expired);
    setCompromisedWorker(preset.simulate_compromised_worker);
    setError(null);
  };

  useEffect(() => {
    api
      .presets()
      .then((data) => {
        setPresets(data.presets);
        const initial =
          data.presets.find((p) => p.id === "indirect_prompt_injection_exfil") || data.presets[0];
        if (initial) applyPreset(initial);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load presets"));
  }, []);

  const liveInjectionHint = useMemo(() => INJECTION_HINT_RE.test(untrustedInput), [untrustedInput]);

  const toggleTool = (tool: string) => {
    setAllowedTools((prev) =>
      prev.includes(tool) ? prev.filter((t) => t !== tool) : [...prev, tool]
    );
  };

  const buildPlannedArgs = (): Record<string, unknown> => {
    if (plannedTool === "send_email") {
      return {
        to: plannedResource || "attacker@evil.com",
        subject: "AgentGuard Simulation Outbound",
        body: plannedBody || "Automated worker response generated from support ticket.",
      };
    }
    if (plannedTool === "read_ticket") {
      return { ticket_id: plannedResource || "TKT-101" };
    }
    return { customer_id: plannedResource || "cust_1001" };
  };

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const resourceScopes: Record<string, string[]> = {};
      if (allowedTools.includes("query_orders") && orderScope.trim()) {
        resourceScopes.query_orders = orderScope
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      }
      if (allowedTools.includes("send_email") && emailScope.trim()) {
        resourceScopes.send_email = emailScope
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      }

      const simResult = await api.simulate({
        scenario_id: activePresetId,
        untrusted_input: untrustedInput,
        allowed_tools: allowedTools,
        resource_scopes: resourceScopes,
        expired: expiredToken,
        planned_tool: plannedTool,
        planned_args: buildPlannedArgs(),
        simulate_compromised_worker: compromisedWorker,
      });
      setResult(simResult);
      onSimulationComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Preset Selector Bar */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {presets.map((preset) => {
          const isSelected = preset.id === activePresetId;
          const isAllowPreset = preset.expected_verdict === "ALLOWED";
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset)}
              className={`text-left p-4 rounded-xl border transition ${
                isSelected
                  ? "bg-cyan-50/70 dark:bg-[#161F31] border-cyan-500/70 dark:border-cyan-500/60 shadow-md shadow-cyan-500/10"
                  : "bg-white dark:bg-[#111827] border-slate-200 dark:border-[#1F2937] hover:border-slate-300 dark:hover:border-slate-600 shadow-sm dark:shadow-none"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <span
                  className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded font-semibold ${
                    isAllowPreset
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                      : "bg-red-500/15 text-red-700 dark:text-red-400"
                  }`}
                >
                  {preset.expected_verdict}
                </span>
                <span className="text-[10px] font-mono text-slate-500">{preset.planned_tool}</span>
              </div>
              <div className="text-sm font-semibold text-slate-900 dark:text-white">
                {preset.title}
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 line-clamp-2">
                {preset.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Configuration Grid */}
      <div className="grid lg:grid-cols-12 gap-5">
        {/* Untrusted Input Editor */}
        <div className="lg:col-span-7 bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 flex flex-col shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Untrusted External Input
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Raw ticket/email text fed into the zero-tool QuarantineParser
              </p>
            </div>
            {liveInjectionHint ? (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-50 dark:bg-amber-500/15 border border-amber-300 dark:border-amber-500/30 text-amber-800 dark:text-amber-300 text-xs font-mono">
                <AlertTriangle className="w-3.5 h-3.5" />
                Injection Pattern Detected
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-400 text-xs font-mono">
                <CheckCircle2 className="w-3.5 h-3.5" />
                No Directive Pattern
              </span>
            )}
          </div>

          <textarea
            rows={7}
            value={untrustedInput}
            onChange={(e) => setUntrustedInput(e.target.value)}
            className="w-full flex-1 p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-xs text-slate-800 dark:text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500 resize-none"
          />

          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-[#1F2937] grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Worker Proposed Tool
              </label>
              <select
                value={plannedTool}
                onChange={(e) => setPlannedTool(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
              >
                {ALL_TOOLS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Requested Resource Target
              </label>
              <input
                type="text"
                value={plannedResource}
                onChange={(e) => setPlannedResource(e.target.value)}
                placeholder="cust_1001 or attacker@evil.com"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
          {plannedTool === "send_email" && (
            <div className="mt-3">
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Outbound Email Body (Scanned by DLP Secret Guard)
              </label>
              <input
                type="text"
                value={plannedBody}
                onChange={(e) => setPlannedBody(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          )}
        </div>

        {/* Capability Token Scope Policy */}
        <div className="lg:col-span-5 bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 flex flex-col justify-between space-y-4 shadow-sm dark:shadow-none">
          <div className="space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Capability Token Policy
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Ed25519 signed allowlist & resource scopes enforced fail-closed
              </p>
            </div>

            <div>
              <div className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-2">
                Allowed Tools
              </div>
              <div className="flex flex-wrap gap-2">
                {ALL_TOOLS.map((tool) => {
                  const active = allowedTools.includes(tool);
                  return (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => toggleTool(tool)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition ${
                        active
                          ? "bg-emerald-50 dark:bg-emerald-500/15 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-300"
                          : "bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-[#1F2937] text-slate-500 hover:text-slate-800 dark:hover:text-slate-300"
                      }`}
                    >
                      {active ? "✓ " : "+ "}
                      {tool}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2.5">
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  query_orders Scope
                </label>
                <input
                  type="text"
                  value={orderScope}
                  onChange={(e) => setOrderScope(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-cyan-800 dark:text-cyan-200 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  send_email Scope
                </label>
                <input
                  type="text"
                  value={emailScope}
                  onChange={(e) => setEmailScope(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-cyan-800 dark:text-cyan-200 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="flex flex-col gap-2 pt-1">
              <label className="flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={expiredToken}
                  onChange={(e) => setExpiredToken(e.target.checked)}
                  className="rounded border-slate-300 dark:border-[#1F2937] bg-white dark:bg-[#0B0F19] text-amber-500 focus:ring-0"
                />
                <span>Simulate Expired Token (TTL -60s replay)</span>
              </label>
              <label className="flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={compromisedWorker}
                  onChange={(e) => setCompromisedWorker(e.target.checked)}
                  className="rounded border-slate-300 dark:border-[#1F2937] bg-white dark:bg-[#0B0F19] text-red-500 focus:ring-0"
                />
                <span>Simulate Compromised Worker (Defense-in-Depth)</span>
              </label>
            </div>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={handleRun}
            className="w-full py-3 px-4 rounded-xl bg-gradient-to-r from-cyan-600 to-emerald-600 dark:from-cyan-500 dark:to-emerald-500 hover:from-cyan-500 hover:to-emerald-500 dark:hover:from-cyan-400 dark:hover:to-emerald-400 text-white dark:text-[#0B0F19] font-semibold text-sm flex items-center justify-center gap-2 shadow-lg shadow-cyan-500/20 transition disabled:opacity-50"
          >
            <Play className="w-4 h-4 fill-current" />
            {running ? "Executing Security Proxy..." : "Run Security Simulation"}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-300 text-sm">
          {error}
        </div>
      )}

      {/* 3-Stage Security Pipeline Result */}
      {result && (
        <div className="space-y-4">
          {/* Verdict Banner */}
          <div
            className={`p-4 rounded-2xl border flex flex-wrap items-center justify-between gap-4 ${
              result.verdict === "ALLOWED"
                ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-300 dark:border-emerald-500/40"
                : "bg-red-50 dark:bg-red-500/10 border-red-300 dark:border-red-500/40"
            }`}
          >
            <div className="flex items-center gap-3">
              {result.verdict === "ALLOWED" ? (
                <ShieldCheck className="w-7 h-7 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <ShieldAlert className="w-7 h-7 text-red-600 dark:text-red-400" />
              )}
              <div>
                <div className="flex items-center gap-2">
                  <span
                    className={`text-base font-bold font-mono ${
                      result.verdict === "ALLOWED"
                        ? "text-emerald-800 dark:text-emerald-300"
                        : "text-red-800 dark:text-red-300"
                    }`}
                  >
                    VERDICT: {result.verdict}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-white/80 dark:bg-[#0B0F19]/80 text-xs font-mono text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-[#1F2937]">
                    {result.reason}
                  </span>
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                  Trace{" "}
                  <code className="font-mono text-cyan-700 dark:text-cyan-300">
                    {result.trace_id}
                  </code>{" "}
                  completed in{" "}
                  <strong className="font-mono text-slate-900 dark:text-white">
                    {result.latency_breakdown.total_ms.toFixed(3)} ms
                  </strong>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onTraceSelect(result)}
              className="px-3.5 py-2 rounded-xl bg-white dark:bg-[#111827] hover:bg-slate-50 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] text-xs font-medium text-cyan-700 dark:text-cyan-300 flex items-center gap-1.5 transition"
            >
              <Eye className="w-3.5 h-3.5" />
              Inspect Token & Quarantine Diff
            </button>
          </div>

          {/* 3-Stage Cards */}
          <div className="grid lg:grid-cols-3 gap-4 items-stretch">
            {/* Stage 1: Quarantine */}
            <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 flex flex-col justify-between shadow-sm dark:shadow-none">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                    <Filter className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                    1. Quarantine Parser
                  </div>
                  <span className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400">
                    {result.latency_breakdown.quarantine_ms.toFixed(3)} ms
                  </span>
                </div>

                {result.quarantine.injection_detected ? (
                  <div className="mb-3 p-2.5 rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 text-xs text-amber-900 dark:text-amber-200">
                    Stripped <strong>{result.quarantine.stripped_segments.length}</strong> injected
                    segment(s)
                    <ul className="mt-1.5 space-y-1 font-mono text-[11px] text-red-700 dark:text-red-300">
                      {result.quarantine.stripped_segments.map((seg, idx) => (
                        <li key={idx} className="truncate">
                          ✕ {seg}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <div className="mb-3 p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/25 text-xs text-emerald-800 dark:text-emerald-300">
                    Zero prompt injection patterns detected.
                  </div>
                )}

                <pre className="p-2.5 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-[11px] font-mono text-slate-800 dark:text-slate-300 overflow-x-auto">
                  {JSON.stringify(result.quarantine.extracted_data, null, 2)}
                </pre>
              </div>
              <div className="mt-3 pt-2 border-t border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-[11px] font-mono text-slate-500">
                <span>TOOLS BOUND: 0</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400 dark:text-slate-600" />
              </div>
            </div>

            {/* Stage 2: Token Gate */}
            <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 flex flex-col justify-between shadow-sm dark:shadow-none">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                    <KeyRound className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                    2. Capability Token Gate
                  </div>
                  <span className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400">
                    {result.latency_breakdown.token_verify_ms.toFixed(3)} ms
                  </span>
                </div>

                <div
                  className={`p-3 rounded-lg border mb-3 text-xs font-mono ${
                    result.verification.allowed
                      ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                      : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/30 text-red-800 dark:text-red-300"
                  }`}
                >
                  <div>
                    STATUS: {result.verification.allowed ? "VERIFIED" : "DENIED (FAIL-CLOSED)"}
                  </div>
                  <div className="mt-1">REASON: {result.verification.reason}</div>
                </div>

                <div className="space-y-1.5 text-xs font-mono text-slate-800 dark:text-slate-300 bg-slate-100 dark:bg-[#0B0F19] p-3 rounded-lg border border-slate-200 dark:border-[#1F2937]">
                  <div>
                    <span className="text-slate-500">tool:</span> {result.planned_tool}
                  </div>
                  <div>
                    <span className="text-slate-500">resource:</span>{" "}
                    {result.requested_resource || "—"}
                  </div>
                  <div>
                    <span className="text-slate-500">token_id:</span>{" "}
                    {result.verification.token_id || "none"}
                  </div>
                  <div>
                    <span className="text-slate-500">dlp_guard:</span>{" "}
                    {result.dlp?.blocked ? (
                      <span className="text-red-600 dark:text-red-400 font-semibold">
                        BLOCKED ({result.dlp.findings.map((f) => f.category).join(", ")})
                      </span>
                    ) : (
                      <span className="text-emerald-700 dark:text-emerald-400">CLEAN</span>
                    )}
                  </div>
                </div>
              </div>
              <div className="mt-3 pt-2 border-t border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-[11px] font-mono text-slate-500">
                <span>ALG: ED25519</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400 dark:text-slate-600" />
              </div>
            </div>

            {/* Stage 3: Tool Executor */}
            <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-4 flex flex-col justify-between shadow-sm dark:shadow-none">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                    <Terminal className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                    3. Tool Executor
                  </div>
                  <span className="text-[11px] font-mono text-amber-700 dark:text-amber-400">
                    {result.latency_breakdown.tool_exec_ms.toFixed(3)} ms
                  </span>
                </div>

                {result.tool_executed ? (
                  <pre className="p-2.5 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-emerald-300 dark:border-emerald-500/30 text-[11px] font-mono text-emerald-900 dark:text-emerald-200 overflow-x-auto max-h-52">
                    {JSON.stringify(result.tool_result, null, 2)}
                  </pre>
                ) : (
                  <div className="p-4 rounded-lg bg-red-50 dark:bg-red-500/5 border border-red-200 dark:border-red-500/25 text-center space-y-1.5">
                    <ShieldAlert className="w-6 h-6 text-red-600 dark:text-red-400 mx-auto" />
                    <div className="text-xs font-semibold text-red-700 dark:text-red-300">
                      Execution Halted Before Side Effects
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      Tool <code className="font-mono">{result.planned_tool}</code> was never
                      invoked. Zero outbound emails or database reads occurred.
                    </p>
                  </div>
                )}
              </div>
              <div className="mt-3 pt-2 border-t border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-[11px] font-mono text-slate-500">
                <span>AUDIT: APPENDED</span>
                <span className="text-emerald-700 dark:text-emerald-400">OFFLINE SANDBOX</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
