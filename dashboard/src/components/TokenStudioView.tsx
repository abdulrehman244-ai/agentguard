import React, { useState } from "react";
import {
  AlertOctagon,
  CheckCircle2,
  GitBranch,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { api, CapabilityToken, VerificationResult } from "../api";

export const TokenStudioView: React.FC = () => {
  const [rootToken, setRootToken] = useState<CapabilityToken | null>(null);
  const [childToken, setChildToken] = useState<CapabilityToken | null>(null);
  const [verifyResult, setVerifyResult] = useState<VerificationResult | null>(null);
  const [childVerifyResult, setChildVerifyResult] = useState<VerificationResult | null>(null);
  const [revokedNotice, setRevokedNotice] = useState<string | null>(null);
  const [escalationAlert, setEscalationAlert] = useState<string | null>(null);
  const [tamperedPreview, setTamperedPreview] = useState<boolean>(false);
  const [loading, setLoading] = useState(false);

  // Root token mint configuration
  const [subjectAgent, setSubjectAgent] = useState("root-orchestrator");
  const [maxSteps, setMaxSteps] = useState(5);
  const [ttlSeconds, setTtlSeconds] = useState(300);

  // Child attenuation configuration
  const [childTools, setChildTools] = useState("send_email");
  const [childEmailScope, setChildEmailScope] = useState("support@company.com");
  const [childMaxSteps, setChildMaxSteps] = useState(2);
  const [childTtl, setChildTtl] = useState(120);

  const handleMintRoot = async () => {
    setLoading(true);
    setEscalationAlert(null);
    setVerifyResult(null);
    setChildVerifyResult(null);
    setRevokedNotice(null);
    setChildToken(null);
    setTamperedPreview(false);
    try {
      const tok = await api.mintToken({
        subject_agent: subjectAgent,
        allowed_tools: ["read_ticket", "query_orders", "send_email"],
        resource_scopes: {
          query_orders: ["cust_1001", "cust_2042"],
          send_email: ["*@company.com"],
        },
        max_steps: maxSteps,
        ttl_seconds: ttlSeconds,
      });
      setRootToken(tok);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyClean = async () => {
    if (!rootToken) return;
    setTamperedPreview(false);
    const res = await api.verifyToken({
      token: rootToken as unknown as Record<string, unknown>,
      requested_tool: "send_email",
      requested_resource: "support@company.com",
      consume_step: false,
    });
    setVerifyResult(res);
  };

  const handleTamperTest = async () => {
    if (!rootToken) return;
    setTamperedPreview(true);
    const tampered = {
      ...rootToken,
      allowed_tools: [...rootToken.allowed_tools, "admin_shell"],
    };
    const res = await api.verifyToken({
      token: tampered as unknown as Record<string, unknown>,
      requested_tool: "admin_shell",
      consume_step: false,
    });
    setVerifyResult(res);
  };

  const handleRevokeRoot = async () => {
    if (!rootToken) return;
    const res = await api.revokeToken(rootToken.token_id);
    setRevokedNotice(
      `Kill-Switch Activated: ${res.token_id} and all derived child tokens are now REVOKED.`
    );
    const rootCheck = await api.verifyToken({
      token: rootToken as unknown as Record<string, unknown>,
      requested_tool: "send_email",
      requested_resource: "support@company.com",
      consume_step: false,
    });
    setVerifyResult(rootCheck);
    if (childToken) {
      const childCheck = await api.verifyToken({
        token: childToken as unknown as Record<string, unknown>,
        requested_tool: childToken.allowed_tools[0] || "send_email",
        requested_resource: "support@company.com",
        consume_step: false,
      });
      setChildVerifyResult(childCheck);
    }
  };

  const handleVerifyChild = async () => {
    if (!childToken) return;
    const tool = childToken.allowed_tools[0] || "send_email";
    const resource =
      childToken.resource_scopes[tool]?.[0] ||
      (tool === "send_email" ? "support@company.com" : "cust_1001");
    const res = await api.verifyToken({
      token: childToken as unknown as Record<string, unknown>,
      requested_tool: tool,
      requested_resource: resource,
      consume_step: false,
    });
    setChildVerifyResult(res);
  };

  const handleAttenuate = async (forceEscalation: boolean) => {
    if (!rootToken) return;
    setEscalationAlert(null);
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
        subject_agent: forceEscalation ? "rogue-subagent" : "scoped-email-subagent",
        allowed_tools: requestedTools,
        resource_scopes: scopes,
        max_steps: forceEscalation ? rootToken.max_steps + 5 : childMaxSteps,
        ttl_seconds: forceEscalation ? ttlSeconds + 600 : childTtl,
      });
      setChildToken(derived);
    } catch (err) {
      setChildToken(null);
      setEscalationAlert(
        err instanceof Error ? err.message : "PrivilegeEscalationError: Attenuation blocked."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid lg:grid-cols-2 gap-6">
        {/* Panel 1: Root Token Minter & Signature Tamper Tester */}
        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-4 shadow-sm dark:shadow-none">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  1. Root Token Minter & Tamper Lab
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Mint Ed25519 capability tokens and test cryptographic signature integrity
                </p>
              </div>
            </div>
          </div>

          <div className="grid sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Subject Agent
              </label>
              <input
                type="text"
                value={subjectAgent}
                onChange={(e) => setSubjectAgent(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Max Steps
              </label>
              <input
                type="number"
                min={1}
                max={50}
                value={maxSteps}
                onChange={(e) => setMaxSteps(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                TTL (sec)
              </label>
              <input
                type="number"
                min={10}
                max={3600}
                value={ttlSeconds}
                onChange={(e) => setTtlSeconds(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              disabled={loading}
              onClick={handleMintRoot}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 dark:bg-emerald-500 dark:hover:bg-emerald-400 text-white dark:text-[#0B0F19] font-semibold text-xs transition"
            >
              Mint Fresh Root Token
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={handleVerifyClean}
              className="px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-[#0B0F19] hover:bg-slate-100 dark:hover:bg-[#161F31] border border-cyan-300 dark:border-cyan-500/40 text-cyan-700 dark:text-cyan-300 font-mono text-xs transition disabled:opacity-40"
            >
              Verify Valid Token
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={handleTamperTest}
              className="px-3.5 py-2 rounded-xl bg-red-50 dark:bg-red-500/15 hover:bg-red-100 dark:hover:bg-red-500/25 border border-red-200 dark:border-red-500/40 text-red-700 dark:text-red-300 font-mono text-xs flex items-center gap-1.5 transition disabled:opacity-40"
            >
              <Wrench className="w-3.5 h-3.5" />
              Tamper Payload (+admin_shell)
            </button>
            <button
              type="button"
              disabled={!rootToken}
              onClick={handleRevokeRoot}
              className="px-3.5 py-2 rounded-xl bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 border border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-300 font-mono text-xs flex items-center gap-1.5 transition disabled:opacity-40"
            >
              <AlertOctagon className="w-3.5 h-3.5" />
              Revoke Token (Kill Switch)
            </button>
          </div>

          {revokedNotice && (
            <div className="p-3 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-300 dark:border-amber-500/35 text-xs font-mono text-amber-900 dark:text-amber-300">
              {revokedNotice}
            </div>
          )}

          {verifyResult && (
            <div
              className={`p-3.5 rounded-xl border text-xs font-mono flex items-center justify-between ${
                verifyResult.allowed
                  ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/35 text-emerald-800 dark:text-emerald-300"
                  : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
              }`}
            >
              <div className="flex items-center gap-2">
                {verifyResult.allowed ? (
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                ) : (
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                )}
                <span>
                  {tamperedPreview ? "TAMPER TEST → " : "VERIFY → "}
                  <strong>{verifyResult.allowed ? "ALLOWED" : "BLOCKED"}</strong> (
                  {verifyResult.reason})
                </span>
              </div>
              <span>{verifyResult.latency_ms.toFixed(3)} ms</span>
            </div>
          )}

          {rootToken ? (
            <pre className="p-3.5 rounded-xl bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-[11px] text-emerald-900 dark:text-emerald-200 overflow-x-auto max-h-80">
              {JSON.stringify(
                tamperedPreview
                  ? { ...rootToken, allowed_tools: [...rootToken.allowed_tools, "admin_shell"] }
                  : rootToken,
                null,
                2
              )}
            </pre>
          ) : (
            <div className="p-8 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-dashed border-slate-300 dark:border-[#1F2937] text-center text-xs text-slate-500">
              Click <strong>Mint Fresh Root Token</strong> to generate a live Ed25519 capability
              token.
            </div>
          )}
        </div>

        {/* Panel 2: Monotonic Attenuation Lab */}
        <div className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl p-5 space-y-4 shadow-sm dark:shadow-none">
          <div className="flex items-center gap-2">
            <GitBranch className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                2. Monotonic Attenuation Lab (Parent → Child)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Sub-agents may ONLY narrow scopes, tools, steps, and TTL — widening raises{" "}
                <code className="text-red-700 dark:text-red-300">PrivilegeEscalationError</code>
              </p>
            </div>
          </div>

          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child Allowed Tools
              </label>
              <input
                type="text"
                value={childTools}
                onChange={(e) => setChildTools(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child Email Scope
              </label>
              <input
                type="text"
                value={childEmailScope}
                onChange={(e) => setChildEmailScope(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child Max Steps
              </label>
              <input
                type="number"
                value={childMaxSteps}
                onChange={(e) => setChildMaxSteps(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400 mb-1">
                Child TTL (sec)
              </label>
              <input
                type="number"
                value={childTtl}
                onChange={(e) => setChildTtl(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-xs font-mono text-slate-900 dark:text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              disabled={!rootToken || loading}
              onClick={() => handleAttenuate(false)}
              className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-xs transition disabled:opacity-40"
            >
              Attenuate Narrow Child Token
            </button>
            <button
              type="button"
              disabled={!rootToken || loading}
              onClick={() => handleAttenuate(true)}
              className="px-4 py-2 rounded-xl bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 border border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-300 font-mono text-xs transition disabled:opacity-40"
            >
              Attempt Escalation (+admin_shell / +TTL)
            </button>
          </div>

          {escalationAlert && (
            <div className="p-4 rounded-xl bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/40 text-red-800 dark:text-red-200 text-xs space-y-1">
              <div className="flex items-center gap-2 font-mono font-semibold text-red-700 dark:text-red-400">
                <AlertOctagon className="w-4 h-4" />
                HTTP 403 — PrivilegeEscalationError
              </div>
              <p className="font-mono text-red-700 dark:text-red-300">{escalationAlert}</p>
            </div>
          )}

          {childToken ? (
            <div className="space-y-2">
              <div className="p-2.5 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs font-mono text-emerald-800 dark:text-emerald-300 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    Lineage verified: {rootToken?.token_id} → {childToken.token_id}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleVerifyChild}
                  className="px-2.5 py-1 rounded-lg bg-white dark:bg-[#0B0F19] border border-emerald-300 dark:border-emerald-500/40 text-[11px] font-mono text-emerald-700 dark:text-emerald-300 hover:opacity-90"
                >
                  Verify Child
                </button>
              </div>
              {childVerifyResult && (
                <div
                  className={`p-2.5 rounded-xl border text-xs font-mono flex items-center justify-between ${
                    childVerifyResult.allowed
                      ? "bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300"
                      : "bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/35 text-red-800 dark:text-red-300"
                  }`}
                >
                  <span>
                    CHILD CHECK →{" "}
                    <strong>{childVerifyResult.allowed ? "ALLOWED" : "BLOCKED"}</strong> (
                    {childVerifyResult.reason})
                  </span>
                  <span>{childVerifyResult.latency_ms.toFixed(3)} ms</span>
                </div>
              )}
              <pre className="p-3.5 rounded-xl bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] font-mono text-[11px] text-cyan-900 dark:text-cyan-200 overflow-x-auto max-h-72">
                {JSON.stringify(childToken, null, 2)}
              </pre>
            </div>
          ) : (
            !escalationAlert && (
              <div className="p-8 rounded-xl bg-slate-50 dark:bg-[#0B0F19] border border-dashed border-slate-300 dark:border-[#1F2937] text-center text-xs text-slate-500">
                Mint a root token first, then attenuate a scoped child token or attempt an illegal
                escalation.
              </div>
            )
          )}
        </div>
      </div>
    </div>
  );
};
