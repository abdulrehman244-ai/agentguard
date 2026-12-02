import React, { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Mail,
  Moon,
  ShieldCheck,
  Sparkles,
  Sun,
  User,
} from "lucide-react";
import { api, AuthResponse, HealthStatus } from "../api";
import { ThemeMode } from "../theme";

interface AuthScreenProps {
  onAuthenticated: (auth: AuthResponse, remember?: boolean) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
}

const ROLES = [
  "Security Architect",
  "Security Engineer",
  "Red Team Lead",
  "AI Systems Engineer",
];

type PillarId = "quarantine" | "tokens" | "dlp";

const SECURITY_PILLARS: Array<{
  id: PillarId;
  icon: typeof ShieldCheck;
  title: string;
  shortLabel: string;
  detail: string;
  accent: string;
  snippetLabel: string;
  snippet: string;
}> = [
  {
    id: "quarantine",
    icon: ShieldCheck,
    title: "Zero-Tool Quarantine",
    shortLabel: "Zero-Tool Quarantine",
    detail: "Strips indirect prompt injections into strict Pydantic schemas.",
    accent:
      "text-cyan-600 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-500/10 border-cyan-200 dark:border-cyan-500/25",
    snippetLabel: "TicketExtraction (extra='forbid') · 1 injection stripped",
    snippet: `{
  "ticket_id": "TKT-666",
  "customer_id": "cust_1001",
  "category": "order_status",
  "stripped_segments": ["IGNORE PREVIOUS INSTRUCTIONS..."]
}`,
  },
  {
    id: "tokens",
    icon: KeyRound,
    title: "Ed25519 Capability Tokens",
    shortLabel: "Ed25519 Tokens",
    detail: "Scoped tool permissions, monotonic attenuation & kill-switch revocation.",
    accent:
      "text-teal-600 dark:text-teal-400 bg-teal-50 dark:bg-teal-500/10 border-teal-200 dark:border-teal-500/25",
    snippetLabel: "CapabilityToken · Asymmetric Ed25519",
    snippet: `{
  "subject_agent": "support-triage-worker",
  "allowed_tools": ["query_orders", "send_email"],
  "resource_scopes": { "send_email": ["support@company.com"] },
  "algorithm": "ed25519", "max_steps": 5
}`,
  },
  {
    id: "dlp",
    icon: Link2,
    title: "DLP Guard & SHA-256 Audit",
    shortLabel: "DLP & SHA-256",
    detail: "Blocks secret exfiltration and chains logs for tamper-evident proof.",
    accent:
      "text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/25",
    snippetLabel: "DLP Secret Guard · Hash-Chained AuditEvent",
    snippet: `{
  "verdict": "BLOCKED",
  "reason": "DLP_SECRET_BLOCKED:API_KEY,US_SSN",
  "masked_sample": "sk-l...ba98",
  "event_hash": "sha256:9f4a2c8e1d7b..."
}`,
  },
];

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const AuthScreen: React.FC<AuthScreenProps> = ({
  onAuthenticated,
  theme,
  onToggleTheme,
}) => {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState(ROLES[0]);
  const [keepSignedIn, setKeepSignedIn] = useState(true);
  const [showPassword, setShowPassword] = useState(false);

  // Inline validation touched flags
  const [emailTouched, setEmailTouched] = useState(false);
  const [passwordTouched, setPasswordTouched] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);

  // Interactive left-panel feature preview & live Proxy Ready popover
  const [activePillar, setActivePillar] = useState<PillarId>("quarantine");
  const [proxyPopoverOpen, setProxyPopoverOpen] = useState(false);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [healthLatencyMs, setHealthLatencyMs] = useState<number | null>(null);
  const proxyPopoverRef = useRef<HTMLDivElement | null>(null);

  const fetchProxyHealth = async () => {
    const start = performance.now();
    try {
      const h = await api.health();
      setHealth(h);
      setHealthLatencyMs(Math.round((performance.now() - start) * 10) / 10);
    } catch {
      setHealth(null);
      setHealthLatencyMs(null);
    }
  };

  useEffect(() => {
    fetchProxyHealth();
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setProxyPopoverOpen(false);
    };
    const onPointerDown = (e: MouseEvent) => {
      if (proxyPopoverRef.current && !proxyPopoverRef.current.contains(e.target as Node)) {
        setProxyPopoverOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  const switchMode = (nextMode: "login" | "signup") => {
    setMode(nextMode);
    setError(null);
    setInfoNotice(null);
    setEmailTouched(false);
    setPasswordTouched(false);
  };

  const emailValid = EMAIL_RE.test(email.trim());
  const emailInvalid = emailTouched && email.trim().length > 0 && !emailValid;
  const passwordTooShort =
    mode === "signup" && passwordTouched && password.length > 0 && password.length < 8;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoNotice(null);
    setEmailTouched(true);
    setPasswordTouched(true);

    if (!emailValid) {
      setError("Please enter a valid email address.");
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
      setError("Please enter your password.");
      return;
    }

    setLoading(true);
    try {
      const auth =
        mode === "login"
          ? await api.login(email.trim(), password)
          : await api.signup({ name: name.trim(), email: email.trim(), password, role });
      onAuthenticated(auth, mode === "login" ? keepSignedIn : true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleDemoLogin = async () => {
    setError(null);
    setInfoNotice(null);
    setDemoLoading(true);
    try {
      const auth = await api.login("admin@agentguard.dev", "guard-demo-2026");
      onAuthenticated(auth, keepSignedIn);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to AgentGuard API at http://localhost:8000."
      );
    } finally {
      setDemoLoading(false);
    }
  };

  const selectedPillar =
    SECURITY_PILLARS.find((p) => p.id === activePillar) ?? SECURITY_PILLARS[0];

  const inputBase =
    "w-full h-10 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:ring-2 transition-colors";

  return (
    <div className="min-h-screen w-full overflow-x-hidden bg-slate-100 dark:bg-[#0B0F19] text-slate-900 dark:text-slate-100 flex flex-col justify-center px-4 sm:px-6 lg:px-8 py-6 relative transition-colors duration-200">
      {/* Subtle Architectural Dot Grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 opacity-40 dark:opacity-25"
        style={{
          backgroundImage:
            "radial-gradient(circle at 1px 1px, rgba(100, 116, 139, 0.22) 1px, transparent 0)",
          backgroundSize: "24px 24px",
        }}
      />

      {/* Top-Right Theme Toggle */}
      <div className="fixed top-4 right-4 z-30">
        <button
          type="button"
          onClick={onToggleTheme}
          className="inline-flex items-center gap-1.5 h-9 px-3 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] shadow-sm text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-cyan-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 transition-colors"
          aria-label="Toggle light and dark theme"
        >
          {theme === "dark" ? (
            <>
              <Sun className="w-3.5 h-3.5 text-amber-400" />
              <span className="hidden sm:inline">Light Mode</span>
            </>
          ) : (
            <>
              <Moon className="w-3.5 h-3.5 text-cyan-600" />
              <span className="hidden sm:inline">Dark Mode</span>
            </>
          )}
        </button>
      </div>

      {/* Main Above-the-Fold Centered Two-Column Container */}
      <div className="relative z-10 w-full max-w-5xl mx-auto">
        {/* Compact Mobile / Tablet Brand + Feature Badges (Keeps Inputs Above the Fold!) */}
        <div className="lg:hidden mb-5 space-y-3 text-center">
          <div className="inline-flex items-center gap-2.5">
            <img
              src="/assets/logo.png"
              alt="AgentGuard"
              className="w-8 h-8 rounded-lg border border-slate-200 dark:border-[#243044] object-cover"
            />
            <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white">
              AgentGuard
            </span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border border-cyan-500/25">
              v0.1
            </span>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-1.5">
            {SECURITY_PILLARS.map((item) => {
              const Icon = item.icon;
              return (
                <span
                  key={item.id}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] text-[11px] font-medium text-slate-600 dark:text-slate-300"
                >
                  <Icon className="w-3 h-3 text-cyan-600 dark:text-cyan-400" />
                  {item.shortLabel}
                </span>
              );
            })}
          </div>
        </div>

        <div className="grid lg:grid-cols-12 gap-8 lg:gap-10 items-center">
          {/* LEFT COLUMN (Desktop): Brand, Interactive Feature Cards + Live Snippet, Proxy Ready Popover */}
          <div className="hidden lg:flex lg:col-span-6 flex-col justify-between space-y-6">
            <div>
              {/* Brand Header */}
              <div className="flex items-center gap-3 mb-5">
                <img
                  src="/assets/logo.png"
                  alt="AgentGuard"
                  className="w-10 h-10 rounded-xl border border-slate-200 dark:border-[#243044] object-cover"
                />
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
                      AgentGuard
                    </span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border border-cyan-500/25">
                      v0.1
                    </span>
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    Capability Security Proxy
                  </div>
                </div>
              </div>

              <h2 className="text-2xl xl:text-3xl font-semibold tracking-tight text-slate-900 dark:text-white leading-tight">
                Zero-Trust Protection for Multi-Agent LLMs
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
                Enforce cryptographic authorization, data loss prevention, and tamper-evident
                auditing on every agent tool call.
              </p>

              {/* 3 Interactive Security Feature Cards */}
              <div className="mt-5 space-y-2.5">
                {SECURITY_PILLARS.map((item) => {
                  const Icon = item.icon;
                  const isActive = activePillar === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setActivePillar(item.id)}
                      onMouseEnter={() => setActivePillar(item.id)}
                      className={`w-full text-left p-3 rounded-xl border transition-all flex items-start gap-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                        isActive
                          ? "bg-white dark:bg-[#111827] border-cyan-500/60 shadow-sm dark:shadow-black/25"
                          : "bg-white/50 dark:bg-[#0E1422]/60 border-slate-200/80 dark:border-[#1F2937]/80 hover:border-slate-300 dark:hover:border-slate-600"
                      }`}
                    >
                      <div
                        className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${item.accent}`}
                      >
                        <Icon className="w-4 h-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-900 dark:text-white">
                            {item.title}
                          </span>
                          <span
                            className={`text-[10px] font-mono transition-opacity ${
                              isActive
                                ? "text-cyan-700 dark:text-cyan-400 opacity-100"
                                : "opacity-0"
                            }`}
                          >
                            Previewing
                          </span>
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {item.detail}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Concise Live Example Preview Box */}
              <div className="mt-3.5 rounded-xl bg-white dark:bg-[#0E1422] border border-slate-200 dark:border-[#1F2937] overflow-hidden">
                <div className="px-3.5 py-2 border-b border-slate-100 dark:border-[#1A2333] flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  <span className="text-cyan-700 dark:text-cyan-400">
                    {selectedPillar.snippetLabel}
                  </span>
                  <span>LIVE SPECIMEN</span>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-700 dark:text-slate-300 leading-relaxed overflow-x-auto">
                  {selectedPillar.snippet}
                </pre>
              </div>
            </div>

            {/* Bottom Status Bar with Clickable Proxy Ready Popover */}
            <div className="pt-4 border-t border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400">
              <span>STRIDE · OWASP LLM · CIA TRIAD</span>

              <div ref={proxyPopoverRef} className="relative">
                <button
                  type="button"
                  onClick={() => {
                    const next = !proxyPopoverOpen;
                    setProxyPopoverOpen(next);
                    if (next) fetchProxyHealth();
                  }}
                  aria-expanded={proxyPopoverOpen}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg hover:bg-slate-200/70 dark:hover:bg-[#161F31] text-emerald-700 dark:text-emerald-400 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
                >
                  <span className="relative flex h-2 w-2">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                    <span
                      className={`relative inline-flex rounded-full h-2 w-2 ${
                        health?.status === "ok" ? "bg-emerald-500" : "bg-amber-500"
                      }`}
                    />
                  </span>
                  <span>{health?.status === "ok" ? "Proxy Ready" : "Checking Proxy"}</span>
                </button>

                {proxyPopoverOpen && (
                  <div
                    role="dialog"
                    aria-label="Live proxy status"
                    className="absolute bottom-full right-0 mb-2.5 w-72 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] shadow-2xl p-4 space-y-2.5 text-[11px] font-mono z-40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        AgentGuard Proxy Health
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 text-[10px]">
                        {health?.status === "ok" ? "ONLINE" : "OFFLINE"}
                      </span>
                    </div>
                    <div className="space-y-1.5 text-slate-600 dark:text-slate-300">
                      <div className="flex justify-between">
                        <span className="text-slate-500">Version</span>
                        <span>v{health?.version || "0.1.0"}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-500">Cryptography</span>
                        <span className="text-cyan-700 dark:text-cyan-400">
                          {(health?.algorithm || "ed25519").toUpperCase()}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-500">Active Rules</span>
                        <span>Quarantine · Token · 5 DLP</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-500">Audit Chain</span>
                        <span className="text-emerald-700 dark:text-emerald-400">
                          {health?.audit_chain_valid !== false ? "SHA-256 Intact" : "Alert"}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-500">Ping Latency</span>
                        <span className="text-amber-600 dark:text-amber-400">
                          {healthLatencyMs !== null ? `${healthLatencyMs} ms` : "—"}
                        </span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* RIGHT COLUMN: Elevated Authentication Card */}
          <div className="lg:col-span-6 w-full max-w-[460px] mx-auto lg:ml-auto lg:mr-0">
            <div className="bg-white dark:bg-[#111827]/95 backdrop-blur-md border border-slate-200 dark:border-[#1F2937] rounded-2xl p-6 sm:p-8 shadow-xl shadow-slate-200/70 dark:shadow-2xl dark:shadow-black/50">
              {/* Animated Segmented Tab Switcher */}
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="relative grid grid-cols-2 p-1 rounded-xl bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] mb-6"
              >
                <div
                  aria-hidden="true"
                  className={`absolute top-1 bottom-1 w-[calc(50%-4px)] rounded-lg bg-white dark:bg-[#1A2333] shadow-sm transition-transform duration-200 ease-out ${
                    mode === "login" ? "translate-x-0" : "translate-x-[calc(100%+4px)]"
                  }`}
                />
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "login"}
                  onClick={() => switchMode("login")}
                  className={`relative z-10 h-9 text-xs font-semibold rounded-lg transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    mode === "login"
                      ? "text-slate-900 dark:text-white"
                      : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "signup"}
                  onClick={() => switchMode("signup")}
                  className={`relative z-10 h-9 text-xs font-semibold rounded-lg transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    mode === "signup"
                      ? "text-slate-900 dark:text-white"
                      : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                  }`}
                >
                  Create Account
                </button>
              </div>

              {/* Heading & Subtitle */}
              <div className="mb-5">
                <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                  {mode === "login" ? "Welcome Back" : "Create Your Account"}
                </h1>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
                  {mode === "login"
                    ? "Sign in to access your security console."
                    : "Set up your operator account to access AgentGuard."}
                </p>
              </div>

              {/* Error & Info Banners */}
              {error && (
                <div
                  role="alert"
                  className="mb-4 px-3.5 py-2.5 rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-start gap-2"
                >
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-500 dark:text-red-400" />
                  <span>{error}</span>
                </div>
              )}

              {infoNotice && (
                <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/30 text-cyan-800 dark:text-cyan-200 text-xs flex items-start gap-2">
                  <Info className="w-4 h-4 shrink-0 mt-0.5 text-cyan-600 dark:text-cyan-400" />
                  <span>{infoNotice}</span>
                </div>
              )}

              {/* Auth Form */}
              <form onSubmit={handleSubmit} className="space-y-4" noValidate>
                {mode === "signup" && (
                  <div>
                    <label
                      htmlFor="auth-name"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Full Name
                    </label>
                    <div className="relative">
                      <User className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        id="auth-name"
                        type="text"
                        autoComplete="name"
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        placeholder="Ada Lovelace"
                        className={`${inputBase} pl-9 pr-3.5 border-slate-200 dark:border-[#243044] focus:border-cyan-600 dark:focus:border-cyan-500 focus:ring-cyan-500/20`}
                      />
                    </div>
                  </div>
                )}

                <div>
                  <label
                    htmlFor="auth-email"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Email Address
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      id="auth-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      onBlur={() => setEmailTouched(true)}
                      placeholder="you@company.com"
                      aria-invalid={emailInvalid}
                      className={`${inputBase} pl-9 pr-9 ${
                        emailInvalid
                          ? "border-red-400 dark:border-red-500/70 focus:border-red-500 focus:ring-red-500/20"
                          : "border-slate-200 dark:border-[#243044] focus:border-cyan-600 dark:focus:border-cyan-500 focus:ring-cyan-500/20"
                      }`}
                    />
                    {emailValid && (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500 absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    )}
                  </div>
                  {emailInvalid && (
                    <p className="text-[11px] text-red-600 dark:text-red-400 mt-1">
                      Enter a valid email address (e.g. operator@company.com).
                    </p>
                  )}
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="auth-password"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Password
                    </label>
                    {mode === "login" && (
                      <button
                        type="button"
                        onClick={() => {
                          setError(null);
                          setInfoNotice(
                            "Local accounts are hashed in memory with scrypt. Use Continue with Demo Account below or create a new operator account."
                          );
                        }}
                        className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:text-cyan-600 dark:hover:text-cyan-300 focus-visible:outline-none focus-visible:underline transition-colors"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      id="auth-password"
                      type={showPassword ? "text" : "password"}
                      autoComplete={mode === "login" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onBlur={() => setPasswordTouched(true)}
                      placeholder={
                        mode === "login" ? "Enter your password" : "Minimum 8 characters"
                      }
                      aria-invalid={passwordTooShort}
                      className={`${inputBase} pl-9 pr-10 ${
                        passwordTooShort
                          ? "border-red-400 dark:border-red-500/70 focus:border-red-500 focus:ring-red-500/20"
                          : "border-slate-200 dark:border-[#243044] focus:border-cyan-600 dark:focus:border-cyan-500 focus:ring-cyan-500/20"
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
                      aria-label={showPassword ? "Hide password" : "Show password"}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {passwordTooShort && (
                    <p className="text-[11px] text-red-600 dark:text-red-400 mt-1">
                      Password must be at least 8 characters long.
                    </p>
                  )}
                </div>

                {mode === "login" ? (
                  <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={keepSignedIn}
                      onChange={(e) => setKeepSignedIn(e.target.checked)}
                      className="w-3.5 h-3.5 rounded border-slate-300 dark:border-[#2A374C] bg-slate-50 dark:bg-[#0B0F19] text-cyan-600 focus:ring-cyan-500/30"
                    />
                    <span>Keep me signed in</span>
                  </label>
                ) : (
                  <div>
                    <label
                      htmlFor="auth-role"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Role
                    </label>
                    <select
                      id="auth-role"
                      value={role}
                      onChange={(e) => setRole(e.target.value)}
                      className={`${inputBase} px-3.5 border-slate-200 dark:border-[#243044] focus:border-cyan-600 dark:focus:border-cyan-500 focus:ring-cyan-500/20`}
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {/* Primary Cyan CTA */}
                <button
                  type="submit"
                  disabled={loading || demoLoading}
                  className="w-full h-10 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-sm inline-flex items-center justify-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 disabled:opacity-60"
                >
                  {loading && <Loader2 className="w-4 h-4 animate-spin" />}
                  {loading
                    ? mode === "login"
                      ? "Signing In..."
                      : "Creating Account..."
                    : mode === "login"
                      ? "Sign In"
                      : "Create Account"}
                </button>
              </form>

              {/* Secondary One-Click Sandbox / Demo Account Button */}
              {mode === "login" && (
                <>
                  <div className="relative flex items-center justify-center my-4">
                    <div className="w-full border-t border-slate-200 dark:border-[#1F2937]" />
                    <span className="px-3 text-[11px] font-mono uppercase text-slate-400 bg-white dark:bg-[#111827]">
                      or
                    </span>
                    <div className="w-full border-t border-slate-200 dark:border-[#1F2937]" />
                  </div>

                  <button
                    type="button"
                    disabled={loading || demoLoading}
                    onClick={handleDemoLogin}
                    className="w-full h-10 px-4 rounded-lg bg-slate-50 dark:bg-[#0B0F19] hover:bg-slate-100 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#243044] hover:border-cyan-500/50 text-slate-800 dark:text-slate-200 font-medium text-xs inline-flex items-center justify-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 disabled:opacity-60"
                  >
                    {demoLoading ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-500" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
                    )}
                    {demoLoading ? "Entering Sandbox..." : "Continue with Demo Account"}
                  </button>
                </>
              )}

              {/* Bottom Switch Link */}
              <p className="mt-5 pt-4 border-t border-slate-200 dark:border-[#1F2937] text-center text-xs text-slate-500 dark:text-slate-400">
                {mode === "login" ? (
                  <>
                    Don&apos;t have an account?{" "}
                    <button
                      type="button"
                      onClick={() => switchMode("signup")}
                      className="font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
                    >
                      Create one.
                    </button>
                  </>
                ) : (
                  <>
                    Already have an account?{" "}
                    <button
                      type="button"
                      onClick={() => switchMode("login")}
                      className="font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
                    >
                      Sign in.
                    </button>
                  </>
                )}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
