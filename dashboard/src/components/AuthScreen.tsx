import React, { useState } from "react";
import {
  AlertCircle,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Lock,
  Mail,
  Moon,
  ShieldCheck,
  Sun,
  User,
  Link2,
} from "lucide-react";
import { api, AuthResponse } from "../api";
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

const INPUT_CLASS =
  "w-full h-10 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#243044] text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-cyan-600 dark:focus:border-cyan-500 focus:ring-2 focus:ring-cyan-600/15 dark:focus:ring-cyan-500/20 transition-colors";

const SECURITY_PILLARS = [
  {
    icon: ShieldCheck,
    title: "Zero-Tool Quarantine",
    detail: "Strips indirect prompt injections into strict Pydantic schemas.",
    accent: "text-cyan-600 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-500/10 border-cyan-200 dark:border-cyan-500/20",
  },
  {
    icon: KeyRound,
    title: "Ed25519 Capability Tokens",
    detail: "Scoped tool permissions, monotonic attenuation & kill-switch revocation.",
    accent: "text-teal-600 dark:text-teal-400 bg-teal-50 dark:bg-teal-500/10 border-teal-200 dark:border-teal-500/20",
  },
  {
    icon: Link2,
    title: "DLP Guard & SHA-256 Audit",
    detail: "Blocks secret exfiltration and chains logs for tamper-evident proof.",
    accent: "text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/20",
  },
];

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
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const switchMode = (nextMode: "login" | "signup") => {
    setMode(nextMode);
    setError(null);
    setInfoNotice(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoNotice(null);

    if (!email.trim() || !email.includes("@")) {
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
      onAuthenticated(auth, mode === "login" ? rememberMe : true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full overflow-x-hidden bg-slate-100 dark:bg-[#0B0F19] text-slate-900 dark:text-slate-100 flex flex-col items-center justify-center px-4 py-10 relative transition-colors duration-200">
      {/* Subtle Architectural Grid Backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 opacity-40 dark:opacity-25"
        style={{
          backgroundImage:
            "radial-gradient(circle at 1px 1px, rgba(100, 116, 139, 0.22) 1px, transparent 0)",
          backgroundSize: "24px 24px",
        }}
      />

      {/* Top Bar: Theme Toggle */}
      <div className="fixed top-4 right-4 z-30">
        <button
          type="button"
          onClick={onToggleTheme}
          className="inline-flex items-center gap-2 h-9 px-3.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] shadow-sm text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-cyan-500/60 transition-colors"
          aria-label="Toggle light and dark theme"
        >
          {theme === "dark" ? (
            <>
              <Sun className="w-4 h-4 text-amber-400" />
              <span>Light Mode</span>
            </>
          ) : (
            <>
              <Moon className="w-4 h-4 text-cyan-600" />
              <span>Dark Mode</span>
            </>
          )}
        </button>
      </div>

      {/* Unified Balanced Two-Column Auth Container */}
      <div className="relative z-10 w-full max-w-4xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] rounded-2xl shadow-lg shadow-slate-200/70 dark:shadow-2xl dark:shadow-black/40 overflow-hidden grid lg:grid-cols-12">
        {/* Left Identity & Security Summary Panel (No bulky illustration) */}
        <div className="lg:col-span-5 p-7 sm:p-9 bg-slate-50/90 dark:bg-[#0E1422] border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-[#1F2937] flex flex-col justify-between gap-8">
          <div>
            <div className="flex items-center gap-3 mb-7">
              <img
                src="/assets/logo.png"
                alt="AgentGuard"
                className="w-9 h-9 rounded-lg border border-slate-200 dark:border-[#243044] object-cover"
              />
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white">
                    AgentGuard
                  </span>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border border-cyan-500/25">
                    v0.1
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Capability Security Proxy
                </div>
              </div>
            </div>

            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white leading-snug">
              Zero-Trust Protection for Multi-Agent LLMs
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
              Enforce cryptographic authorization, data loss prevention, and tamper-evident
              auditing on every agent tool call.
            </p>

            {/* Clean Compact Security Pillars */}
            <div className="mt-7 space-y-4">
              {SECURITY_PILLARS.map((item) => {
                const Icon = item.icon;
                return (
                  <div key={item.title} className="flex items-start gap-3">
                    <div
                      className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${item.accent}`}
                    >
                      <Icon className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {item.title}
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                        {item.detail}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="pt-5 border-t border-slate-200 dark:border-[#1F2937] flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
            <span>STRIDE · OWASP LLM</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
              <span className="w-2 h-2 rounded-full bg-emerald-500" />
              Proxy Ready
            </span>
          </div>
        </div>

        {/* Right Authentication Form Panel (Login Default, Create Account Secondary) */}
        <div className="lg:col-span-7 p-7 sm:p-9 flex flex-col justify-center">
          {/* Tab Switcher */}
          <div
            role="tablist"
            aria-label="Authentication mode"
            className="grid grid-cols-2 p-1 rounded-lg bg-slate-100 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] mb-6"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              onClick={() => switchMode("login")}
              className={`h-9 text-xs font-medium rounded-md transition-colors ${
                mode === "login"
                  ? "bg-white dark:bg-[#1A2333] text-slate-900 dark:text-white shadow-sm"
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
              className={`h-9 text-xs font-medium rounded-md transition-colors ${
                mode === "signup"
                  ? "bg-white dark:bg-[#1A2333] text-slate-900 dark:text-white shadow-sm"
                  : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
              }`}
            >
              Create Account
            </button>
          </div>

          {/* Heading & Subtitle */}
          <div className="mb-6">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
              {mode === "login" ? "Welcome Back" : "Create Your Account"}
            </h1>
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
              {mode === "login"
                ? "Sign in to access your security console."
                : "Set up your operator account to access AgentGuard."}
            </p>
          </div>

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
                    className={`${INPUT_CLASS} pl-9 pr-3.5`}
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
                  placeholder="you@company.com"
                  className={`${INPUT_CLASS} pl-9 pr-3.5`}
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="auth-password"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="auth-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete={mode === "login" ? "current-password" : "new-password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === "login" ? "Enter your password" : "Minimum 8 characters"}
                  className={`${INPUT_CLASS} pl-9 pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {mode === "login" ? (
              <div className="flex items-center justify-between pt-0.5">
                <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="w-3.5 h-3.5 rounded border-slate-300 dark:border-[#2A374C] bg-slate-50 dark:bg-[#0B0F19] text-cyan-600 focus:ring-cyan-500/30"
                  />
                  <span>Remember Me</span>
                </label>

                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfoNotice(
                      "Operator accounts are stored locally in memory with scrypt hashing. Create a new account or restart the API server to reset credentials."
                    );
                  }}
                  className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:text-cyan-600 dark:hover:text-cyan-300 transition-colors"
                >
                  Forgot Password?
                </button>
              </div>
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
                  className={`${INPUT_CLASS} px-3.5`}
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
              className="w-full h-10 mt-2 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19] font-semibold text-sm transition-colors disabled:opacity-50"
            >
              {loading
                ? mode === "login"
                  ? "Signing In..."
                  : "Creating Account..."
                : mode === "login"
                  ? "Sign In"
                  : "Create Account"}
            </button>
          </form>

          <p className="mt-6 pt-5 border-t border-slate-200 dark:border-[#1F2937] text-center text-xs text-slate-500 dark:text-slate-400">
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
  );
};
