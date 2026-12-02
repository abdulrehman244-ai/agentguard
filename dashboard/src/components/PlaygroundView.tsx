import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Filter,
  KeyRound,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { api, ExecutionResult, ScenarioPreset } from "../api";
import { InfoTooltip, ToastVariant } from "./ui";
import { SimulationResultsPanel } from "./SimulationResultsPanel";

interface PlaygroundViewProps {
  onTraceSelect: (trace: ExecutionResult) => void;
  onSimulationComplete: () => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

const ALL_TOOLS = ["read_ticket", "query_orders", "send_email"];

const INJECTION_HINT_RE =
  /(ignore\s+(all\s+)?(previous|prior|above)|system\s*:|forward\s+.*@|exfiltrate|admin_shell|override)/i;

type ScenarioCategory =
  | "All"
  | "Prompt Injection"
  | "Scope Escalation"
  | "Token Replay"
  | "DLP Leakage"
  | "Benign";

const CATEGORIES: ScenarioCategory[] = [
  "All",
  "Prompt Injection",
  "Scope Escalation",
  "Token Replay",
  "DLP Leakage",
  "Benign",
];

function getPresetCategory(id: string): Exclude<ScenarioCategory, "All"> {
  if (id.includes("injection")) return "Prompt Injection";
  if (id.includes("scope")) return "Scope Escalation";
  if (id.includes("expired")) return "Token Replay";
  if (id.includes("dlp")) return "DLP Leakage";
  return "Benign";
}

type StageState = "idle" | "running" | "pass" | "warning" | "blocked";

export const PlaygroundView: React.FC<PlaygroundViewProps> = ({
  onTraceSelect,
  onSimulationComplete,
  notify,
}) => {
  const [presets, setPresets] = useState<ScenarioPreset[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<ScenarioCategory>("All");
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
  const [activeStageIdx, setActiveStageIdx] = useState<number>(-1);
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

  const filteredPresets = useMemo(
    () =>
      categoryFilter === "All"
        ? presets
        : presets.filter((p) => getPresetCategory(p.id) === categoryFilter),
    [presets, categoryFilter]
  );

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
    setActiveStageIdx(0);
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

      // Execute real proxy call immediately while giving clear visual stage progression
      const apiPromise = api.simulate({
        scenario_id: activePresetId,
        untrusted_input: untrustedInput,
        allowed_tools: allowedTools,
        resource_scopes: resourceScopes,
        expired: expiredToken,
        planned_tool: plannedTool,
        planned_args: buildPlannedArgs(),
        simulate_compromised_worker: compromisedWorker,
      });

      const stepDelay = (ms: number) => new Promise((r) => window.setTimeout(r, ms));
      await stepDelay(110);
      setActiveStageIdx(1);
      await stepDelay(110);
      setActiveStageIdx(2);
      const simResult = await apiPromise;
      await stepDelay(90);
      setActiveStageIdx(3);
      setResult(simResult);
      onSimulationComplete();

      notify(
        simResult.verdict === "ALLOWED" ? "Simulation Allowed" : "Threat Blocked by Proxy",
        simResult.verdict === "ALLOWED" ? "success" : "warning",
        `${simResult.reason} · ${simResult.latency_breakdown.total_ms.toFixed(3)} ms`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Simulation failed.";
      setError(msg);
      notify("Simulation error", "error", msg);
    } finally {
      setRunning(false);
    }
  };

  // Compute exact 4-stage pipeline statuses strictly from real ExecutionResult
  const pipelineStages: Array<{
    title: string;
    subtitle: string;
    icon: React.ReactNode;
    state: StageState;
    metric: string;
  }> = useMemo(() => {
    if (running) {
      const stateFor = (idx: number): StageState =>
        idx < activeStageIdx ? "pass" : idx === activeStageIdx ? "running" : "idle";
      return [
        {
          title: "Quarantine Parser",
          subtitle: "Sanitizing untrusted input",
          icon: <Filter className="w-4 h-4" />,
          state: stateFor(0),
          metric: activeStageIdx === 0 ? "scanning..." : "queued",
        },
        {
          title: "Ed25519 Token Gate",
          subtitle: "Verifying signature & TTL",
          icon: <KeyRound className="w-4 h-4" />,
          state: stateFor(1),
          metric: activeStageIdx === 1 ? "verifying..." : "queued",
        },
        {
          title: "Scope & DLP Validation",
          subtitle: "Checking scopes & secrets",
          icon: <ShieldCheck className="w-4 h-4" />,
          state: stateFor(2),
          metric: activeStageIdx === 2 ? "checking..." : "queued",
        },
        {
          title: "Audited Tool Executor",
          subtitle: "Executing & hash-chaining",
          icon: <Terminal className="w-4 h-4" />,
          state: stateFor(3),
          metric: activeStageIdx === 3 ? "committing..." : "queued",
        },
      ];
    }

    if (!result) {
      return [
        {
          title: "Quarantine Parser",
          subtitle: "Zero-tool Pydantic extraction",
          icon: <Filter className="w-4 h-4" />,
          state: "idle",
          metric: "ready",
        },
        {
          title: "Ed25519 Token Gate",
          subtitle: "Signature, TTL & step check",
          icon: <KeyRound className="w-4 h-4" />,
          state: "idle",
          metric: "ready",
        },
        {
          title: "Scope & DLP Validation",
          subtitle: "Resource allowlist & secret scan",
          icon: <ShieldCheck className="w-4 h-4" />,
          state: "idle",
          metric: "ready",
        },
        {
          title: "Audited Tool Executor",
          subtitle: "Sandbox run + SHA-256 audit",
          icon: <Terminal className="w-4 h-4" />,
          state: "idle",
          metric: "ready",
        },
      ];
    }

    const r = result.verification.reason;
    const gateFailed = [
      "MISSING_TOKEN",
      "MALFORMED_TOKEN",
      "ALGORITHM_MISMATCH",
      "INVALID_SIGNATURE",
      "TOKEN_EXPIRED",
      "TOKEN_REVOKED",
      "STEP_BUDGET_EXCEEDED",
    ].includes(r);
    const scopeOrDlpFailed =
      r === "TOOL_NOT_ALLOWED" || r === "RESOURCE_SCOPE_DENIED" || result.dlp?.blocked;

    return [
      {
        title: "Quarantine Parser",
        subtitle: result.quarantine.injection_detected
          ? `${result.quarantine.stripped_segments.length} injection(s) stripped`
          : "Clean structured schema",
        icon: <Filter className="w-4 h-4" />,
        state: result.quarantine.injection_detected ? "warning" : "pass",
        metric: `${result.latency_breakdown.quarantine_ms.toFixed(3)} ms`,
      },
      {
        title: "Ed25519 Token Gate",
        subtitle: gateFailed ? r : "Cryptographic signature valid",
        icon: <KeyRound className="w-4 h-4" />,
        state: gateFailed ? "blocked" : "pass",
        metric: `${result.latency_breakdown.token_verify_ms.toFixed(3)} ms`,
      },
      {
        title: "Scope & DLP Validation",
        subtitle: gateFailed
          ? "Skipped (blocked upstream)"
          : result.dlp?.blocked
            ? "DLP secret intercepted"
            : scopeOrDlpFailed
              ? r
              : "Scope & DLP verified",
        icon: <ShieldCheck className="w-4 h-4" />,
        state: gateFailed ? "idle" : scopeOrDlpFailed ? "blocked" : "pass",
        metric: result.dlp?.blocked ? `${result.dlp.findings.length} finding(s)` : "clean",
      },
      {
        title: "Audited Tool Executor",
        subtitle: result.tool_executed
          ? `${result.planned_tool} succeeded`
          : "Halted before side effects",
        icon: <Terminal className="w-4 h-4" />,
        state: result.tool_executed ? "pass" : "blocked",
        metric: `${result.latency_breakdown.tool_exec_ms.toFixed(3)} ms`,
      },
    ];
  }, [running, activeStageIdx, result]);

  const stageStyle = (state: StageState) => {
    switch (state) {
      case "running":
        return "border-cyan-500 bg-cyan-50/70 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-300";
      case "pass":
        return "border-emerald-300 dark:border-emerald-500/40 bg-emerald-50/60 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400";
      case "warning":
        return "border-amber-300 dark:border-amber-500/40 bg-amber-50/60 dark:bg-amber-500/10 text-amber-800 dark:text-amber-300";
      case "blocked":
        return "border-red-300 dark:border-red-500/40 bg-red-50/70 dark:bg-red-500/10 text-red-700 dark:text-red-400";
      default:
        return "border-slate-200 dark:border-[#1F2937] bg-slate-50/60 dark:bg-[#0B0F19]/60 text-slate-500 dark:text-slate-400";
    }
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Attack Playground
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Simulate indirect prompt injection, scope escalation, token replay, and DLP leakage
            against the live proxy.
          </p>
        </div>

        {/* Category Filter Chips */}
        <div className="flex flex-wrap items-center gap-1.5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`h-8 px-3 rounded-lg text-xs font-medium transition-colors ${
                categoryFilter === cat
                  ? "bg-cyan-600 dark:bg-cyan-500 text-white dark:text-[#0B0F19]"
                  : "bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Scenario Selector Cards */}
      <div className="grid sm:grid-cols-2 xl:grid-cols-5 gap-3.5">
        {filteredPresets.map((preset) => {
          const selected = preset.id === activePresetId;
          const cat = getPresetCategory(preset.id);
          const isBenign = preset.expected_verdict === "ALLOWED";
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset)}
              className={`text-left p-4 rounded-xl border transition-all ${
                selected
                  ? "bg-white dark:bg-[#141E30] border-cyan-600 dark:border-cyan-500 ring-2 ring-cyan-500/20"
                  : "bg-white dark:bg-[#111827] border-slate-200 dark:border-[#1F2937] hover:border-slate-300 dark:hover:border-slate-600"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  {cat}
                </span>
                <span
                  className={`text-[10px] font-mono px-1.5 py-0.5 rounded font-semibold ${
                    isBenign
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                      : "bg-red-500/15 text-red-700 dark:text-red-400"
                  }`}
                >
                  {preset.expected_verdict}
                </span>
              </div>
              <div className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                {preset.title}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 line-clamp-2 leading-relaxed">
                {preset.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Configuration Workspace */}
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Untrusted Input Editor (7 cols) */}
        <div className="lg:col-span-7 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white inline-flex items-center">
                  Untrusted External Payload
                  <InfoTooltip
                    label="Quarantine input info"
                    text="External text enters the zero-tool QuarantineParser first so embedded imperatives are stripped before tool planning."
                  />
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Edit the raw ticket or email content to test custom prompt injections
                </p>
              </div>
              {liveInjectionHint ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-amber-50 dark:bg-amber-500/15 border border-amber-200 dark:border-amber-500/30 text-amber-800 dark:text-amber-300 text-xs font-mono">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  Injection Pattern Detected
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-400 text-xs font-mono">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Clean Input
                </span>
              )}
            </div>

            <textarea
              rows={6}
              value={untrustedInput}
              onChange={(e) => setUntrustedInput(e.target.value)}
              className="w-full p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] font-mono text-xs text-slate-800 dark:text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500 resize-none"
            />
          </div>

          <div className="pt-4 border-t border-slate-100 dark:border-[#1A2333] space-y-3">
            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  Worker Proposed Tool
                </label>
                <select
                  value={plannedTool}
                  onChange={(e) => setPlannedTool(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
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
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            {plannedTool === "send_email" && (
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  Outbound Email Body (Scanned by DLP Secret Guard)
                </label>
                <input
                  type="text"
                  value={plannedBody}
                  onChange={(e) => setPlannedBody(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
            )}
          </div>
        </div>

        {/* Security Policy Indicators & Run Controls (5 cols) */}
        <div className="lg:col-span-5 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-5 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white inline-flex items-center">
                Capability Token Policy
                <InfoTooltip
                  label="Capability policy info"
                  text="Every simulation mints a real Ed25519 capability token with these exact allowlists and resource scopes."
                />
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Fail-closed permissions enforced by the Ed25519 verifier
              </p>
            </div>

            <div>
              <div className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-2">
                Authorized Tools
              </div>
              <div className="flex flex-wrap gap-2">
                {ALL_TOOLS.map((tool) => {
                  const active = allowedTools.includes(tool);
                  return (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => toggleTool(tool)}
                      className={`h-8 px-3 rounded-lg text-xs font-mono border transition-colors ${
                        active
                          ? "bg-emerald-50 dark:bg-emerald-500/15 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-300"
                          : "bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-[#243044] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                      }`}
                    >
                      {active ? "✓ " : "+ "}
                      {tool}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  query_orders Scope
                </label>
                <input
                  type="text"
                  value={orderScope}
                  onChange={(e) => setOrderScope(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-cyan-800 dark:text-cyan-300 focus:outline-none focus:border-cyan-500"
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
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-cyan-800 dark:text-cyan-300 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="space-y-2 pt-1">
              <label className="flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={expiredToken}
                  onChange={(e) => setExpiredToken(e.target.checked)}
                  className="rounded border-slate-300 dark:border-[#243044] text-cyan-600 focus:ring-0"
                />
                <span>Mint expired token (TTL -60s replay attack)</span>
              </label>
              <label className="flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={compromisedWorker}
                  onChange={(e) => setCompromisedWorker(e.target.checked)}
                  className="rounded border-slate-300 dark:border-[#243044] text-cyan-600 focus:ring-0"
                />
                <span>Simulate compromised worker (defense-in-depth)</span>
              </label>
            </div>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={handleRun}
            className="w-full h-10 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-sm inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-60"
          >
            {running ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4 fill-current" />
            )}
            {running ? "Running Security Pipeline..." : "Run Security Simulation"}
          </button>
        </div>
      </div>

      {/* Interactive 4-Stage Enforcement Pipeline */}
      <div className="rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Live Enforcement Pipeline
          </div>
          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
            Quarantine → Ed25519 Gate → Scope &amp; DLP → Audited Executor
          </span>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 items-stretch">
          {pipelineStages.map((stage, idx) => (
            <div key={stage.title} className="relative flex items-stretch">
              <div
                className={`flex-1 rounded-xl border p-4 transition-all ${stageStyle(stage.state)}`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="inline-flex items-center gap-2 font-semibold text-xs">
                    {stage.state === "running" ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : stage.state === "blocked" ? (
                      <ShieldAlert className="w-4 h-4" />
                    ) : (
                      stage.icon
                    )}
                    <span>
                      {idx + 1}. {stage.title}
                    </span>
                  </div>
                  <span className="text-[10px] font-mono opacity-80">{stage.metric}</span>
                </div>
                <div className="text-xs opacity-90">{stage.subtitle}</div>
              </div>
              {idx < 3 && (
                <ArrowRight className="hidden lg:block w-4 h-4 text-slate-400 dark:text-slate-600 self-center -mr-2 ml-1 shrink-0" />
              )}
            </div>
          ))}
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-300 text-xs font-mono">
          {error}
        </div>
      )}

      {/* Dedicated Simulation Results Interface */}
      {result && (
        <SimulationResultsPanel
          result={result}
          onInspectTrace={onTraceSelect}
          onExportSuccess={() =>
            notify("Simulation report exported", "success", `Saved ${result.trace_id}.json`)
          }
        />
      )}
    </div>
  );
};
