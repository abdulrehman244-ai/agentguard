import React, { useState } from "react";
import {
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
  Zap,
  AlertCircle,
} from "lucide-react";
import { api, AuthResponse } from "../api";

interface AuthScreenProps {
  onAuthenticated: (auth: AuthResponse) => void;
}

const ROLES = [
  "Security Architect",
  "Security Engineer",
  "Red Team Lead",
  "AI Systems Engineer",
];

export const AuthScreen: React.FC<AuthScreenProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("admin@agentguard.dev");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState(ROLES[1]);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!email.includes("@")) {
      setError("Please enter a valid work email address.");
      return;
    }
    if (mode === "signup" && name.trim().length < 2) {
      setError("Please enter your full name (at least 2 characters).");
      return;
    }
    if (mode === "signup" && password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (mode === "login" && !password) {
      setError("Please enter your password or use One-Click Demo Login.");
      return;
    }

    setLoading(true);
    try {
      const auth =
        mode === "login"
          ? await api.login(email.trim(), password)
          : await api.signup({ name: name.trim(), email: email.trim(), password, role });
      onAuthenticated(auth);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleDemoLogin = async () => {
    setError(null);
    setLoading(true);
    try {
      const auth = await api.login("admin@agentguard.dev", "guard-demo-2026");
      onAuthenticated(auth);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Cannot reach AgentGuard API at http://localhost:8000."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col lg:flex-row">
      {/* Left Brand & Architecture Showcase */}
      <div className="lg:w-[54%] relative overflow-hidden border-b lg:border-b-0 lg:border-r border-[#1F2937] p-8 lg:p-14 flex flex-col justify-between bg-gradient-to-br from-[#0B0F19] via-[#0F1627] to-[#0B0F19]">
        <div className="absolute -top-24 -left-24 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-0 right-0 w-80 h-80 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10">
          <div className="flex items-center gap-3 mb-8">
            <img
              src="/assets/logo.png"
              alt="AgentGuard Logo"
              className="w-11 h-11 rounded-xl border border-cyan-500/30 shadow-lg shadow-cyan-500/10 object-cover"
            />
            <div>
              <span className="text-xl font-bold tracking-tight text-white">AgentGuard</span>
              <span className="ml-2.5 text-[11px] font-mono uppercase tracking-wider px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                v0.1 SDK
              </span>
            </div>
          </div>

          <h1 className="text-3xl lg:text-4xl font-bold tracking-tight text-white leading-tight mb-4">
            Capability-Based Security Proxy for{" "}
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-emerald-400">
              Multi-Agent LLMs
            </span>
          </h1>
          <p className="text-slate-400 text-base max-w-xl leading-relaxed mb-8">
            Stop indirect prompt injection and privilege escalation before untrusted data ever
            triggers a privileged tool call. Zero-tool quarantine meets Ed25519 cryptographic
            capability enforcement.
          </p>

          {/* Architecture Hero Banner */}
          <div className="rounded-xl overflow-hidden border border-[#1F2937] bg-[#111827] shadow-2xl mb-8">
            <img
              src="/assets/architecture-hero.png"
              alt="AgentGuard 3-Stage Security Pipeline"
              className="w-full h-48 lg:h-56 object-cover"
            />
            <div className="px-4 py-2.5 bg-[#0E1422] border-t border-[#1F2937] flex items-center justify-between text-xs font-mono text-slate-400">
              <span className="text-cyan-400">01 Quarantine Parser</span>
              <span className="text-slate-600">→</span>
              <span className="text-emerald-400">02 Ed25519 Token Gate</span>
              <span className="text-slate-600">→</span>
              <span className="text-amber-400">03 Audited Tool Executor</span>
            </div>
          </div>

          {/* 3 Core Security Highlights */}
          <div className="grid sm:grid-cols-3 gap-3.5">
            <div className="p-4 rounded-xl bg-[#111827]/90 border border-[#1F2937]">
              <ShieldCheck className="w-5 h-5 text-cyan-400 mb-2" />
              <div className="text-sm font-semibold text-white mb-1">Zero-Tool Quarantine</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Strips imperative prompt injections into strict Pydantic schemas (
                <code className="text-cyan-300">extra=&quot;forbid&quot;</code>).
              </p>
            </div>
            <div className="p-4 rounded-xl bg-[#111827]/90 border border-[#1F2937]">
              <KeyRound className="w-5 h-5 text-emerald-400 mb-2" />
              <div className="text-sm font-semibold text-white mb-1">Monotonic Tokens</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Ed25519 capability tokens enforce scoped tools, TTLs, and narrow-only attenuation.
              </p>
            </div>
            <div className="p-4 rounded-xl bg-[#111827]/90 border border-[#1F2937]">
              <Zap className="w-5 h-5 text-amber-400 mb-2" />
              <div className="text-sm font-semibold text-white mb-1">Sub-ms Telemetry</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Deterministic offline verification with append-only JSONL lineage and p95 latency.
              </p>
            </div>
          </div>
        </div>

        <div className="relative z-10 mt-8 pt-6 border-t border-[#1F2937]/70 flex items-center justify-between text-xs text-slate-500 font-mono">
          <span>OFFLINE-FIRST DETERMINISTIC RUNTIME</span>
          <span>ED25519 + HMAC-SHA256</span>
        </div>
      </div>

      {/* Right Authentication Form */}
      <div className="lg:w-[46%] flex items-center justify-center p-6 lg:p-12">
        <div className="w-full max-w-md bg-[#111827] border border-[#1F2937] rounded-2xl p-7 shadow-2xl">
          <div className="flex p-1 bg-[#0B0F19] rounded-xl border border-[#1F2937] mb-6">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`flex-1 py-2 text-sm font-medium rounded-lg transition ${
                mode === "login"
                  ? "bg-[#1F2937] text-white shadow"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("signup");
                setError(null);
              }}
              className={`flex-1 py-2 text-sm font-medium rounded-lg transition ${
                mode === "signup"
                  ? "bg-[#1F2937] text-white shadow"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Create Account
            </button>
          </div>

          <div className="mb-5">
            <h2 className="text-xl font-semibold text-white">
              {mode === "login" ? "Access Security Console" : "Create Operator Account"}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {mode === "login"
                ? "Sign in with HMAC-signed Bearer session authentication."
                : "Accounts are hashed locally with scrypt — zero external OAuth required."}
            </p>
          </div>

          {/* One-Click Demo Admin Login */}
          <button
            type="button"
            disabled={loading}
            onClick={handleDemoLogin}
            className="w-full mb-5 py-2.5 px-4 rounded-xl bg-gradient-to-r from-cyan-500/20 to-emerald-500/20 hover:from-cyan-500/30 hover:to-emerald-500/30 border border-cyan-500/40 text-cyan-200 font-medium text-sm flex items-center justify-center gap-2 transition disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4 text-emerald-400" />
            One-Click Demo Login (Admin)
          </button>

          <div className="relative flex items-center justify-center mb-5">
            <div className="w-full border-t border-[#1F2937]" />
            <span className="px-3 text-[11px] font-mono uppercase text-slate-500 bg-[#111827]">
              or credentials
            </span>
            <div className="w-full border-t border-[#1F2937]" />
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "signup" && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Ada Lovelace"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#0B0F19] border border-[#1F2937] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Email Address
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@agentguard.dev"
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#0B0F19] border border-[#1F2937] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === "login" ? "guard-demo-2026" : "Min 8 characters"}
                  className="w-full px-3.5 py-2.5 pr-10 rounded-xl bg-[#0B0F19] border border-[#1F2937] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  aria-label="Toggle password visibility"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {mode === "signup" && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#0B0F19] border border-[#1F2937] text-sm text-white focus:outline-none focus:border-cyan-500"
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#0B0F19] font-semibold text-sm flex items-center justify-center gap-2 transition disabled:opacity-50"
            >
              <Lock className="w-4 h-4" />
              {loading
                ? "Authenticating..."
                : mode === "login"
                  ? "Sign In to Console"
                  : "Create Account & Enter"}
            </button>
          </form>

          <div className="mt-5 p-3 rounded-xl bg-[#0B0F19] border border-[#1F2937] text-[11px] font-mono text-slate-400">
            <div className="text-slate-500 mb-1">SEEDED DEMO CREDENTIALS</div>
            <div>
              Email: <span className="text-cyan-300">admin@agentguard.dev</span>
            </div>
            <div>
              Password: <span className="text-emerald-300">guard-demo-2026</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
