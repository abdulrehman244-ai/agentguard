import React, { useCallback, useEffect, useState } from "react";
import {
  AlertOctagon,
  Check,
  CheckCircle2,
  Copy,
  GitBranch,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { api, CapabilityToken, TokenHistoryItem, VerificationResult } from "../api";
import { ConfirmDialog, EmptyState, InfoTooltip, StatusBadge, ToastVariant } from "./ui";

interface TokenStudioViewProps {
  refreshSignal: number;
  onDataMutated: () => void;
  notify: (title: string, variant?: ToastVariant, description?: string) => void;
}

const ALL_TOOLS = ["read_ticket", "query_orders", "send_email"];
const TTL_PRESETS = [60, 300, 900, 3600];

export const TokenStudioView: React.FC<TokenStudioViewProps> = React.memo(({
  refreshSignal,
  onDataMutated,
  notify,
}) => {
  const [rootToken, setRootToken] = useState<CapabilityToken | null>(null);
  const [childToken, setChildToken] = useState<CapabilityToken | null>(null);
  const [history, setHistory] = useState<TokenHistoryItem[]>([]);
  const [verifyResult, setVerifyResult] = useState<VerificationResult | null>(null);
  const [childVerifyResult, setChildVerifyResult] = useState<VerificationResult | null>(null);
  const [escalationAlert, setEscalationAlert] = useState<string | null>(null);
  const [tamperedPreview, setTamperedPreview] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [pendingRevokeId, setPendingRevokeId] = useState<string | null>(null);

  // Builder state
  const [subjectAgent, setSubjectAgent] = useState("root-orchestrator");
  const [selectedTools, setSelectedTools] = useState<string[]>([
    "read_ticket",
    "query_orders",
    "send_email",
  ]);
  const [orderScopes, setOrderScopes] = useState("cust_1001, cust_2042");
  const [emailScopes, setEmailScopes] = useState("*@company.com");
  const [maxSteps, setMaxSteps] = useState(5);
  const [ttlSeconds, setTtlSeconds] = useState(300);

  // Attenuation builder state
  const [childAgent, setChildAgent] = useState("scoped-email-subagent");
  const [childTools, setChildTools] = useState("send_email");
  const [childEmailScope, setChildEmailScope] = useState("support@company.com");
  const [childMaxSteps, setChildMaxSteps] = useState(2);
  const [childTtl, setChildTtl] = useState(120);

  const loadHistory = useCallback(async () => {
    try {
      const data = await api.tokens();
      setHistory(data.tokens);
    } catch {
      // Ignore transient refresh failure
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory, refreshSignal]);

  const toggleBuilderTool = (tool: string) => {
    setSelectedTools((prev) =>
      prev.includes(tool) ? prev.filter((t) => t !== tool) : [...prev, tool]
    );
  };

  const handleCopyToken = async (tok: CapabilityToken) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(tok, null, 2));
      setCopiedId(tok.token_id);
      notify("Token copied to clipboard", "success", tok.token_id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      notify("Clipboard unavailable", "warning", "Select and copy from the JSON panel.");
    }
  };

  const handleMintRoot = async () => {
    if (selectedTools.length === 0) {
      notify("Select at least one tool", "warning", "Capability tokens require an explicit allowlist.");
      return;
    }
    setLoading(true);
    setEscalationAlert(null);
    setVerifyResult(null);
    setChildVerifyResult(null);
    setChildToken(null);
    setTamperedPreview(false);
    try {
      const scopes: Record<string, string[]> = {};
      if (selectedTools.includes("query_orders") && orderScopes.trim()) {
        scopes.query_orders = orderScopes
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      }
      if (selectedTools.includes("send_email") && emailScopes.trim()) {
        scopes.send_email = emailScopes
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      }
      const tok = await api.mintToken({
        subject_agent: subjectAgent.trim() || "root-orchestrator",
        allowed_tools: selectedTools,
        resource_scopes: scopes,
        max_steps: maxSteps,
        ttl_seconds: ttlSeconds,
      });
      setRootToken(tok);
      onDataMutated();
      await loadHistory();
      notify("Root capability token minted", "success", `Ed25519 signed · ${tok.token_id}`);
    } catch (err) {
      notify("Minting failed", "error", err instanceof Error ? err.message : "Error");
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyClean = async () => {
    if (!rootToken) return;
    setTamperedPreview(false);
    const tool = rootToken.allowed_tools[0] || "read_ticket";
    const resource =
      tool === "send_email"
        ? "support@company.com"
        : tool === "query_orders"
          ? "cust_1001"
          : "TKT-101";
    try {
      const res = await api.verifyToken({
        token: rootToken as unknown as Record<string, unknown>,
        requested_tool: tool,
        requested_resource: resource,
        consume_step: false,
      });
      setVerifyResult(res);
      notify(
        res.allowed ? "Signature & Policy Verified" : `Verification Blocked: ${res.reason}`,
        res.allowed ? "success" : "warning",
        `${res.latency_ms.toFixed(3)} ms`
      );
    } catch (err) {
      notify(
        "Token verification failed",
        "error",
        err instanceof Error ? err.message : "Could not verify capability token."
      );
    }
  };

  const handleTamperTest = async () => {
    if (!rootToken) return;
    setTamperedPreview(true);
    const tampered = {
      ...rootToken,
      allowed_tools: [...rootToken.allowed_tools, "admin_shell"],
    };
    try {
      const res = await api.verifyToken({
        token: tampered as unknown as Record<string, unknown>,
        requested_tool: "admin_shell",
        consume_step: false,
      });
      setVerifyResult(res);
      notify("Tampered token rejected", "warning", `Fail-closed reason: ${res.reason}`);
    } catch (err) {
      notify(
        "Tamper verification failed",
        "error",
        err instanceof Error ? err.message : "Could not verify tampered payload."
      );
    }
  };

  const executeRevoke = async (tokenId: string) => {
    setPendingRevokeId(null);
    try {
      const res = await api.revokeToken(tokenId);
      onDataMutated();
      await loadHistory();
      notify(
        "Token Kill-Switch Activated",
        "warning",
        `${res.token_id} and all attenuated children are now revoked.`
      );
      if (rootToken && rootToken.token_id === tokenId) {
        const rootCheck = await api.verifyToken({
          token: rootToken as unknown as Record<string, unknown>,
          requested_tool: rootToken.allowed_tools[0] || "read_ticket",
          requested_resource: "support@company.com",
          consume_step: false,
        });
        setVerifyResult(rootCheck);
      }
      if (childToken && (childToken.token_id === tokenId || childToken.parent_token_id === tokenId)) {
        const childCheck = await api.verifyToken({
          token: childToken as unknown as Record<string, unknown>,
          requested_tool: childToken.allowed_tools[0] || "send_email",
          requested_resource: "support@company.com",
          consume_step: false,
        });
        setChildVerifyResult(childCheck);
      }
    } catch (err) {
      notify("Revocation failed", "error", err instanceof Error ? err.message : "Error");
    }
  };

  const handleAttenuate = async (forceEscalation: boolean) => {
    if (!rootToken) return;
    setEscalationAlert(null);
    setChildVerifyResult(null);
    setLoading(true);
    try {
      const requestedTools = forceEscalation
        ? ["read_ticket", "send_email", "admin_shell"]
        : childTools
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
      const scopes: Record<string, string[]> = {};
      if (requestedTools.includes("send_email")) {
        scopes.send_email = forceEscalation
          ? ["attacker@evil.com"]
          : childEmailScope
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
      }
      if (requestedTools.includes("query_orders")) {
        scopes.query_orders = ["cust_1001"];
      }

      const derived = await api.attenuateToken({
        parent_token: rootToken,
        subject_agent: forceEscalation ? "rogue-subagent" : childAgent.trim() || "child-agent",
        allowed_tools: requestedTools,
        resource_scopes: scopes,
        max_steps: forceEscalation ? rootToken.max_steps + 5 : childMaxSteps,
        ttl_seconds: forceEscalation ? ttlSeconds + 600 : childTtl,
      });
      setChildToken(derived);
      onDataMutated();
      await loadHistory();
      notify("Child token attenuated", "success", `${rootToken.token_id} → ${derived.token_id}`);
    } catch (err) {
      const detail =
        err instanceof Error ? err.message : "PrivilegeEscalationError: Attenuation blocked.";
      setChildToken(null);
      setEscalationAlert(detail);
      notify("Privilege Escalation Blocked (403)", "warning", detail);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyChild = async () => {
    if (!childToken) return;
    const tool = childToken.allowed_tools[0] || "send_email";
    const resource =
      childToken.resource_scopes[tool]?.[0] ||
      (tool === "send_email" ? "support@company.com" : "cust_1001");
    try {
      const res = await api.verifyToken({
        token: childToken as unknown as Record<string, unknown>,
        requested_tool: tool,
        requested_resource: resource,
        consume_step: false,
      });
      setChildVerifyResult(res);
    } catch (err) {
      notify(
        "Child verification failed",
        "error",
        err instanceof Error ? err.message : "Could not verify child token."
      );
    }
  };

  const handleLoadFromLedger = (tok: TokenHistoryItem) => {
    setRootToken(tok);
    setChildToken(null);
    setVerifyResult(null);
    setChildVerifyResult(null);
    setEscalationAlert(null);
    setTamperedPreview(false);
    setSubjectAgent(tok.subject_agent);
    setSelectedTools(tok.allowed_tools);
    setOrderScopes((tok.resource_scopes.query_orders || []).join(", "));
    setEmailScopes((tok.resource_scopes.send_email || []).join(", "));
    setMaxSteps(tok.max_steps);
    const remainingTtl = Math.max(1, Math.floor((Date.parse(tok.expires_at) - Date.now()) / 1000));
    setTtlSeconds(Number.isFinite(remainingTtl) ? remainingTtl : 300);
    notify("Loaded token into Workbench", "info", `${tok.token_id} ready for verification or attenuation.`);
  };

  const rootLiveItem = rootToken ? history.find((h) => h.token_id === rootToken.token_id) : null;
  const rootRemainingTtl = rootToken
    ? Math.max(0, Math.floor((Date.parse(rootToken.expires_at) - Date.now()) / 1000))
    : ttlSeconds;

  const parsedChildTools = childTools
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const wideningDetected =
    rootToken !== null &&
    (parsedChildTools.some((t) => !rootToken.allowed_tools.includes(t)) ||
      childMaxSteps > Math.max(0, rootToken.max_steps - rootToken.steps_used) ||
      childTtl > rootRemainingTtl);

  return (
    <div className="space-y-8">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Token Studio
        </h1>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          Mint Ed25519 capability tokens, enforce monotonic parent-to-child attenuation, test
          signature tampering, and trigger cascading revocation.
        </p>
      </div>

      {/* Main Two-Column Workbench */}
      <div className="grid lg:grid-cols-2 gap-6">
        {/* 1. Root Capability Builder & Inspector */}
        <div className="ag-glass-panel p-6 space-y-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <KeyRound className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white inline-flex items-center">
                  Capability Token Minter
                  <InfoTooltip
                    label="Capability token info"
                    text="Ed25519 asymmetric signatures bind subject_agent, allowed_tools, resource_scopes, max_steps, and expires_at."
                  />
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Configure least-privilege tool allowlists and expiration TTL
                </p>
              </div>
            </div>
            {rootLiveItem && <StatusBadge status={rootLiveItem.status} />}
          </div>

          <div className="space-y-4">
            {/* Tool Permissions */}
            <div>
              <div className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-2">
                Available Tool Permissions
              </div>
              <div className="flex flex-wrap gap-2">
                {ALL_TOOLS.map((tool) => {
                  const active = selectedTools.includes(tool);
                  return (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => toggleBuilderTool(tool)}
                      className={`h-8 px-3 rounded-lg text-xs font-mono border transition-colors ${
                        active
                          ? "bg-emerald-50 dark:bg-emerald-500/15 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-300"
                          : "bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-[#243044] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200"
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
                  Subject Agent
                </label>
                <input
                  type="text"
                  value={subjectAgent}
                  onChange={(e) => setSubjectAgent(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  Max Steps Budget
                </label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={maxSteps}
                  onChange={(e) =>
                    setMaxSteps(Math.max(1, Math.min(100, Number(e.target.value) || 1)))
                  }
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  query_orders Scope
                </label>
                <input
                  type="text"
                  value={orderScopes}
                  onChange={(e) => setOrderScopes(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-cyan-800 dark:text-cyan-300 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  send_email Scope
                </label>
                <input
                  type="text"
                  value={emailScopes}
                  onChange={(e) => setEmailScopes(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-cyan-800 dark:text-cyan-300 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            {/* TTL Expiration Selector */}
            <div>
              <div className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1.5">
                Expiration TTL (seconds)
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {TTL_PRESETS.map((sec) => (
                  <button
                    key={sec}
                    type="button"
                    onClick={() => setTtlSeconds(sec)}
                    className={`h-8 px-3 rounded-lg text-xs font-mono border transition-colors ${
                      ttlSeconds === sec
                        ? "bg-cyan-600 dark:bg-cyan-500 border-cyan-600 dark:border-cyan-500 text-white dark:text-[#0B0F19] font-semibold"
                        : "bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-[#243044] text-slate-600 dark:text-slate-400"
                    }`}
                  >
                    {sec < 3600 ? `${sec}s` : "1h"}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              disabled={loading}
              onClick={handleMintRoot}
              className="h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-xs transition-colors"
            >
              Mint Ed25519 Token
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={handleVerifyClean}
              className="h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] hover:bg-slate-100 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-700 dark:text-slate-200 disabled:opacity-40"
            >
              Verify Valid
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={handleTamperTest}
              className="h-9 px-3 rounded-lg bg-red-50 dark:bg-red-500/10 hover:bg-red-100 dark:hover:bg-red-500/20 border border-red-200 dark:border-red-500/35 text-red-700 dark:text-red-300 font-mono text-xs inline-flex items-center gap-1.5 disabled:opacity-40"
            >
              <Wrench className="w-3.5 h-3.5" />
              Tamper (+admin_shell)
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={() => rootToken && setPendingRevokeId(rootToken.token_id)}
              className="h-9 px-3 rounded-lg bg-amber-50 dark:bg-amber-500/10 hover:bg-amber-100 dark:hover:bg-amber-500/20 border border-amber-300 dark:border-amber-500/35 text-amber-800 dark:text-amber-300 font-mono text-xs inline-flex items-center gap-1.5 disabled:opacity-40"
            >
              <AlertOctagon className="w-3.5 h-3.5" />
              Kill-Switch Revoke
            </button>
          </div>

          {verifyResult && (
            <div
              className={`p-3 rounded-lg border text-xs font-mono flex items-center justify-between ${
                verifyResult.allowed
                  ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                  : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
              }`}
            >
              <span className="inline-flex items-center gap-2">
                {verifyResult.allowed ? (
                  <ShieldCheck className="w-4 h-4" />
                ) : (
                  <ShieldAlert className="w-4 h-4" />
                )}
                {tamperedPreview ? "TAMPER → " : "VERIFY → "}
                <strong>{verifyResult.allowed ? "ALLOWED" : "BLOCKED"}</strong> ({verifyResult.reason})
              </span>
              <span>{verifyResult.latency_ms.toFixed(3)} ms</span>
            </div>
          )}

          {rootToken ? (
            <div className="relative">
              <button
                type="button"
                onClick={() => handleCopyToken(rootToken)}
                className="absolute top-2.5 right-2.5 h-7 px-2.5 rounded-md bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#243044] text-[11px] font-mono text-slate-600 dark:text-slate-300 hover:border-cyan-500 inline-flex items-center gap-1"
              >
                {copiedId === rootToken.token_id ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-500" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" /> Copy JSON
                  </>
                )}
              </button>
              <pre className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-[11px] text-emerald-900 dark:text-emerald-200 overflow-x-auto max-h-64">
                {JSON.stringify(
                  tamperedPreview
                    ? { ...rootToken, allowed_tools: [...rootToken.allowed_tools, "admin_shell"] }
                    : rootToken,
                  null,
                  2
                )}
              </pre>
            </div>
          ) : (
            <EmptyState
              icon={<KeyRound className="w-5 h-5" />}
              title="No active root token"
              description="Configure tool permissions above and click 'Mint Ed25519 Token' to generate a signed capability token."
            />
          )}
        </div>

        {/* 2. Monotonic Attenuation Lab */}
        <div className="ag-glass-panel p-6 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <GitBranch className="w-5 h-5 text-teal-600 dark:text-teal-400" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white inline-flex items-center">
                  Monotonic Attenuation Lab
                  <InfoTooltip
                    label="Attenuation info"
                    text="Delegated child tokens can only narrow parent tools, resource scopes, step budgets, and TTL. Any widening raises PrivilegeEscalationError (HTTP 403)."
                  />
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Derive least-privilege sub-agent tokens from the active root token
                </p>
              </div>
            </div>
            {rootToken && (
              <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-[10px] font-mono text-cyan-700 dark:text-cyan-300">
                Parent: {rootToken.token_id.slice(0, 12)}
              </span>
            )}
          </div>

          {/* Live Parent → Child Scope Narrowing Diff */}
          {rootToken && (
            <div
              className={`p-3 rounded-xl border text-[11px] font-mono space-y-1.5 ${
                wideningDetected
                  ? "bg-red-50/70 dark:bg-red-500/10 border-red-200 dark:border-red-500/35"
                  : "ag-glass-subpanel"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-slate-500 uppercase text-[10px]">
                  Parent → Child Scope Narrowing
                </span>
                <span
                  className={
                    wideningDetected
                      ? "text-red-600 dark:text-red-400 font-semibold"
                      : "text-emerald-700 dark:text-emerald-400 font-semibold"
                  }
                >
                  {wideningDetected ? "Escalation Will Reject (403)" : "Valid Monotonic Narrowing"}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 pt-1">
                <div>
                  <div className="text-[10px] text-slate-500">Parent Tools / Steps</div>
                  <div className="text-slate-800 dark:text-slate-200 truncate">
                    {rootToken.allowed_tools.join(", ")} ({rootToken.max_steps})
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Child Subset / Steps</div>
                  <div
                    className={
                      wideningDetected
                        ? "text-red-700 dark:text-red-300 truncate"
                        : "text-teal-700 dark:text-teal-300 truncate"
                    }
                  >
                    {parsedChildTools.join(", ") || "none"} ({childMaxSteps})
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child Agent ID
              </label>
              <input
                type="text"
                value={childAgent}
                onChange={(e) => setChildAgent(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child Tools Subset
              </label>
              <input
                type="text"
                value={childTools}
                onChange={(e) => setChildTools(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Narrowed Email Scope
              </label>
              <input
                type="text"
                value={childEmailScope}
                onChange={(e) => setChildEmailScope(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  Steps
                </label>
                <input
                  type="number"
                  min={1}
                  value={childMaxSteps}
                  onChange={(e) => setChildMaxSteps(Math.max(1, Number(e.target.value) || 1))}
                  className="w-full h-9 px-2.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                  TTL (s)
                </label>
                <input
                  type="number"
                  min={1}
                  value={childTtl}
                  onChange={(e) => setChildTtl(Math.max(1, Number(e.target.value) || 1))}
                  className="w-full h-9 px-2.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-xs font-mono text-slate-900 dark:text-white"
                />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!rootToken || loading}
              onClick={() => handleAttenuate(false)}
              className="h-9 px-4 rounded-lg bg-teal-600 hover:bg-teal-500 dark:bg-teal-500 dark:hover:bg-teal-400 text-white dark:text-[#0B0F19] font-semibold text-xs transition-colors disabled:opacity-40"
            >
              Attenuate Narrow Child
            </button>
            <button
              type="button"
              disabled={!rootToken || loading}
              onClick={() => handleAttenuate(true)}
              className="h-9 px-3.5 rounded-lg bg-red-50 dark:bg-red-500/10 hover:bg-red-100 dark:hover:bg-red-500/20 border border-red-200 dark:border-red-500/35 text-red-700 dark:text-red-300 font-mono text-xs transition-colors disabled:opacity-40"
            >
              Test Privilege Escalation (403)
            </button>
          </div>

          {escalationAlert && (
            <div className="p-3.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/35 text-xs space-y-1">
              <div className="font-mono font-semibold text-red-700 dark:text-red-400 flex items-center gap-1.5">
                <AlertOctagon className="w-4 h-4" />
                HTTP 403 — PrivilegeEscalationError
              </div>
              <div className="font-mono text-red-700 dark:text-red-300">{escalationAlert}</div>
            </div>
          )}

          {childToken ? (
            <div className="space-y-2.5">
              <div className="p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs font-mono text-emerald-800 dark:text-emerald-300 flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  {rootToken?.token_id} → {childToken.token_id}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={handleVerifyChild}
                    className="h-7 px-2.5 rounded bg-white dark:bg-[#0B0F19] border border-emerald-300 dark:border-emerald-500/40 text-[11px]"
                  >
                    Verify Child
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCopyToken(childToken)}
                    className="h-7 px-2.5 rounded bg-white dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-[11px] text-slate-600 dark:text-slate-300"
                  >
                    Copy
                  </button>
                </div>
              </div>
              {childVerifyResult && (
                <div
                  className={`p-2.5 rounded-lg border text-xs font-mono flex items-center justify-between ${
                    childVerifyResult.allowed
                      ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                      : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
                  }`}
                >
                  <span>
                    CHILD VERIFY → <strong>{childVerifyResult.allowed ? "ALLOWED" : "BLOCKED"}</strong> (
                    {childVerifyResult.reason})
                  </span>
                  <span>{childVerifyResult.latency_ms.toFixed(3)} ms</span>
                </div>
              )}
              <pre className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-[11px] text-cyan-900 dark:text-cyan-200 overflow-x-auto max-h-60">
                {JSON.stringify(childToken, null, 2)}
              </pre>
            </div>
          ) : (
            !escalationAlert && (
              <EmptyState
                icon={<GitBranch className="w-5 h-5" />}
                title="Ready for monotonic delegation"
                description="Mint a root token first, then narrow its permissions for a sub-agent or attempt an illegal privilege escalation."
              />
            )
          )}
        </div>
      </div>

      {/* Real Issued Token History Table */}
      <div className="ag-glass-panel overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200/80 dark:border-white/[0.07] flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Issued Capability Token Ledger ({history.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live history of real tokens minted by Token Studio and Attack Playground
            </p>
          </div>
          <button
            type="button"
            onClick={loadHistory}
            className="h-8 px-3 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-600 dark:text-slate-300 inline-flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>

        {history.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<KeyRound className="w-5 h-5" />}
              title="No capability tokens issued yet"
              description="Mint a token above or run an Attack Playground simulation to inspect live token history and revocation status."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 dark:bg-[#0E1422] border-b border-slate-200 dark:border-[#1F2937] text-[11px] font-mono uppercase text-slate-500">
                  <th className="py-3 px-4">Token &amp; Lineage</th>
                  <th className="py-3 px-4">Subject Agent</th>
                  <th className="py-3 px-4">Allowed Tools</th>
                  <th className="py-3 px-4">Steps</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1A2333] text-xs font-mono">
                {history.slice(0, 20).map((tok) => (
                  <tr key={tok.token_id} className="hover:bg-slate-50 dark:hover:bg-[#161F31]">
                    <td className="py-3 px-4">
                      <div className="text-cyan-700 dark:text-cyan-400">{tok.token_id}</div>
                      {tok.parent_token_id && (
                        <div className="text-[10px] text-slate-500">
                          parent: {tok.parent_token_id}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-900 dark:text-white">{tok.subject_agent}</td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                      {tok.allowed_tools.join(", ")}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                      {tok.steps_used}/{tok.max_steps}
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={tok.status} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {tok.status === "ACTIVE" && (
                          <button
                            type="button"
                            onClick={() => handleLoadFromLedger(tok)}
                            className="h-7 px-2 rounded bg-cyan-500/10 border border-cyan-500/30 text-[11px] text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/20 transition-colors"
                          >
                            Use as Root
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleCopyToken(tok)}
                          className="h-7 px-2 rounded bg-slate-100 dark:bg-white/[0.04] border border-slate-200 dark:border-white/[0.09] text-[11px] text-slate-600 dark:text-slate-300 hover:border-cyan-500"
                        >
                          {copiedId === tok.token_id ? "Copied" : "Copy"}
                        </button>
                        {tok.status !== "REVOKED" && (
                          <button
                            type="button"
                            onClick={() => setPendingRevokeId(tok.token_id)}
                            className="h-7 px-2 rounded bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-[11px] text-red-700 dark:text-red-300"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Confirmation Dialog for Destructive Kill-Switch Revocation */}
      <ConfirmDialog
        open={pendingRevokeId !== null}
        title="Activate Token Kill-Switch?"
        description={`Revoking ${pendingRevokeId} immediately invalidates this token and cascades revocation to all derived child tokens. Subsequent verification checks will fail closed with TOKEN_REVOKED.`}
        confirmLabel="Revoke Token"
        destructive
        onCancel={() => setPendingRevokeId(null)}
        onConfirm={() => pendingRevokeId && executeRevoke(pendingRevokeId)}
      />
    </div>
  );
});

TokenStudioView.displayName = "TokenStudioView";
