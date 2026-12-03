import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  Bell,
  Bot,
  CheckCheck,
  CheckCircle2,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sun,
  UserCircle2,
  X,
} from "lucide-react";
import {
  api,
  AuditChainVerification,
  AuditEvent,
  AuthResponse,
  ExecutionResult,
  getStoredToken,
  HealthStatus,
  setStoredToken,
  UserProfile,
} from "./api";
import { useTheme } from "./theme";
import { AuthScreen } from "./components/AuthScreen";
import { OverviewView } from "./components/OverviewView";
import { PlaygroundView } from "./components/PlaygroundView";
import { TokenStudioView } from "./components/TokenStudioView";
import { AgentMonitorView } from "./components/AgentMonitorView";
import { AuditLatencyView } from "./components/AuditLatencyView";
import { TestSuiteView } from "./components/TestSuiteView";
import { TraceDrawer } from "./components/TraceDrawer";
import { ConfirmDialog, formatTime, ToastStack, useToasts } from "./components/ui";

type NavId = "overview" | "playground" | "tokens" | "agents" | "audit" | "tests";

const NAV_ITEMS: Array<{
  id: NavId;
  label: string;
  section: "Monitor" | "Security Labs";
  icon: React.ReactNode;
}> = [
  { id: "overview", label: "Overview", section: "Monitor", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "agents", label: "Agent Monitor", section: "Monitor", icon: <Bot className="w-4 h-4" /> },
  { id: "audit", label: "Audit & Latency", section: "Monitor", icon: <Activity className="w-4 h-4" /> },
  { id: "playground", label: "Attack Playground", section: "Security Labs", icon: <Shield className="w-4 h-4" /> },
  { id: "tokens", label: "Token Studio", section: "Security Labs", icon: <KeyRound className="w-4 h-4" /> },
  { id: "tests", label: "Test Suite", section: "Security Labs", icon: <FlaskConical className="w-4 h-4" /> },
];

export const App: React.FC = () => {
  const { theme, toggleTheme } = useTheme();
  const { toasts, push: notify, dismiss } = useToasts();

  const [user, setUser] = useState<UserProfile | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [activeNav, setActiveNav] = useState<NavId>("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [selectedTrace, setSelectedTrace] = useState<ExecutionResult | null>(null);
  const [refreshSignal, setRefreshSignal] = useState(0);

  // Live topbar telemetry
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [chainInfo, setChainInfo] = useState<AuditChainVerification | null>(null);
  const [lastChainCheck, setLastChainCheck] = useState<string | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [blockedAlerts, setBlockedAlerts] = useState<AuditEvent[]>([]);
  const [readAlertIds, setReadAlertIds] = useState<Set<string>>(new Set());

  // Popovers & dialogs
  const [chainPopoverOpen, setChainPopoverOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState(false);

  const chainRef = useRef<HTMLDivElement | null>(null);
  const notifRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const existing = getStoredToken();
    if (!existing) {
      setBootstrapping(false);
      return;
    }
    api
      .me()
      .then((profile) => setUser(profile))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setBootstrapping(false));
  }, []);

  // Esc key & click-outside close for topbar popovers and mobile drawer
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setChainPopoverOpen(false);
        setNotifOpen(false);
        setMobileNavOpen(false);
      }
    };
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (chainRef.current && !chainRef.current.contains(target)) {
        setChainPopoverOpen(false);
      }
      if (notifRef.current && !notifRef.current.contains(target)) {
        setNotifOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  // Automatically sign out cleanly if a session token expires or is revoked server-side
  useEffect(() => {
    const onUnauthorized = () => {
      setStoredToken(null);
      setUser((prev) => {
        if (prev) {
          notify(
            "Session expired",
            "warning",
            "Your session token expired or was invalidated. Please sign in again."
          );
        }
        return null;
      });
      setSelectedTrace(null);
      setNotifOpen(false);
      setChainPopoverOpen(false);
    };
    window.addEventListener("agentguard:unauthorized", onUnauthorized);
    return () => window.removeEventListener("agentguard:unauthorized", onUnauthorized);
  }, [notify]);

  const refreshShellTelemetry = useCallback(async () => {
    if (!user) return;
    try {
      const [h, ch, blocked] = await Promise.all([
        api.health(),
        api.verifyAuditChain(),
        api.audit({ verdict: "BLOCKED" }),
      ]);
      setHealth(h);
      setChainInfo(ch);
      setLastChainCheck(formatTime());
      setBlockedAlerts(blocked.events.slice(0, 8));
    } catch {
      setHealth(null);
    }
  }, [user]);

  useEffect(() => {
    refreshShellTelemetry();
  }, [refreshShellTelemetry, refreshSignal]);

  const handleReverifyChain = async () => {
    setVerifyingChain(true);
    try {
      const ch = await api.verifyAuditChain();
      setChainInfo(ch);
      setLastChainCheck(formatTime());
      notify(
        ch.valid ? "Cryptographic Chain Verified" : "Chain Tampering Detected!",
        ch.valid ? "success" : "error",
        `${ch.checked_events} SHA-256 link(s) checked · ${ch.reason}`
      );
    } catch (err) {
      notify(
        "Chain verification failed",
        "error",
        err instanceof Error ? err.message : "Could not verify SHA-256 audit chain."
      );
    } finally {
      setVerifyingChain(false);
    }
  };

  const unreadAlerts = blockedAlerts.filter((ev) => !readAlertIds.has(ev.event_id));

  const markAllRead = () => {
    setReadAlertIds(new Set(blockedAlerts.map((ev) => ev.event_id)));
    notify("Alerts marked as read", "info", "All current blocked threat alerts cleared.");
  };

  const handleAuthenticated = (auth: AuthResponse, remember = true) => {
    setStoredToken(auth.access_token, remember);
    setUser(auth.user);
    setActiveNav("overview");
    notify("Signed in to AgentGuard", "success", `Welcome, ${auth.user.name} (${auth.user.role}).`);
  };

  const executeSignOut = async () => {
    setConfirmLogout(false);
    try {
      await api.logout();
    } catch {
      // Clear local token even if expired
    } finally {
      setStoredToken(null);
      setUser(null);
      setSelectedTrace(null);
      setNotifOpen(false);
      setChainPopoverOpen(false);
      notify("Signed out", "info", "Session Bearer token revoked server-side.");
    }
  };

  const bumpRefresh = useCallback(() => setRefreshSignal((n) => n + 1), []);
  const handleNavigate = useCallback((tab: NavId) => setActiveNav(tab), []);
  const handleCloseTrace = useCallback(() => setSelectedTrace(null), []);
  const handleCancelLogout = useCallback(() => setConfirmLogout(false), []);

  if (bootstrapping) {
    return (
      <div className="min-h-screen bg-slate-100 dark:bg-[#0B0F19] flex items-center justify-center text-xs font-mono text-cyan-600 dark:text-cyan-400">
        Verifying AgentGuard session...
      </div>
    );
  }

  if (!user) {
    return (
      <>
        <AuthScreen
          onAuthenticated={handleAuthenticated}
          theme={theme}
          onToggleTheme={toggleTheme}
        />
        <ToastStack toasts={toasts} onDismiss={dismiss} />
      </>
    );
  }

  const activeLabel = NAV_ITEMS.find((n) => n.id === activeNav)?.label ?? "Overview";

  const renderNavSection = (section: "Monitor" | "Security Labs") => (
    <div key={section} className="space-y-1">
      <div className="px-3 pt-3 pb-1 text-[10px] font-mono uppercase tracking-wider text-slate-400 dark:text-slate-500">
        {section}
      </div>
      {NAV_ITEMS.filter((item) => item.section === section).map((item) => {
        const active = activeNav === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              setActiveNav(item.id);
              setMobileNavOpen(false);
            }}
            className={`w-full h-9 px-3 rounded-lg text-xs font-medium flex items-center gap-2.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
              active
                ? "bg-cyan-50 dark:bg-[#142234] text-cyan-700 dark:text-cyan-300 font-semibold"
                : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-[#161F31] hover:text-slate-900 dark:hover:text-slate-100"
            }`}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        );
      })}
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-100 dark:bg-[#0B0F19] text-slate-900 dark:text-slate-100 flex relative transition-colors duration-200">
      {/* Subtle Ambient Console Backdrop Glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
      >
        <div className="absolute -top-40 left-1/2 -translate-x-1/2 w-[920px] h-[420px] rounded-full bg-cyan-500/[0.05] dark:bg-cyan-500/[0.055] blur-3xl" />
        <div className="absolute bottom-0 right-1/4 w-[540px] h-[320px] rounded-full bg-teal-500/[0.03] dark:bg-teal-500/[0.04] blur-3xl" />
      </div>

      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-60 shrink-0 bg-white/85 dark:bg-[#0B101D]/85 backdrop-blur-xl border-r border-slate-200/80 dark:border-white/[0.07] sticky top-0 h-screen z-20">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-200/80 dark:border-white/[0.07]">
          <img
            src="/assets/logo.png"
            alt="AgentGuard"
            className="w-8 h-8 rounded-lg border border-slate-200 dark:border-white/[0.1] object-cover"
          />
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white leading-tight">
              AgentGuard
            </div>
            <div className="text-[10px] font-mono text-slate-500">Security Proxy Console</div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-3 overflow-y-auto space-y-2" aria-label="Primary navigation">
          {renderNavSection("Monitor")}
          {renderNavSection("Security Labs")}
        </nav>

        <div className="p-4 border-t border-slate-200/80 dark:border-white/[0.07] text-[11px] font-mono space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-slate-500">Proxy Engine</span>
            <span
              className={`inline-flex items-center gap-1.5 ${
                health?.status === "ok"
                  ? "text-emerald-700 dark:text-emerald-400"
                  : "text-red-600 dark:text-red-400"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  health?.status === "ok" ? "bg-emerald-500" : "bg-red-500"
                }`}
              />
              {health?.status === "ok" ? "Online" : "Offline"}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-500">
            <span>Crypto</span>
            <span className="text-slate-700 dark:text-slate-300">
              {(health?.algorithm || "ed25519").toUpperCase()}
            </span>
          </div>
        </div>
      </aside>

      {/* Mobile Slide-Over Sidebar */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/50 dark:bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 w-64 bg-white dark:bg-[#0E1422] border-r border-slate-200 dark:border-[#1F2937] h-full flex flex-col">
            <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-[#1F2937]">
              <div className="flex items-center gap-2.5">
                <img src="/assets/logo.png" alt="AgentGuard" className="w-7 h-7 rounded-lg" />
                <span className="text-sm font-bold text-slate-900 dark:text-white">AgentGuard</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-900 dark:hover:text-white"
                aria-label="Close navigation"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-2">
              {renderNavSection("Monitor")}
              {renderNavSection("Security Labs")}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="relative z-10 flex-1 min-w-0 flex flex-col">
        {/* Top Navigation Bar */}
        <header className="sticky top-0 z-30 h-16 bg-white/85 dark:bg-[#0B101D]/80 backdrop-blur-xl border-b border-slate-200/80 dark:border-white/[0.07] px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-2 rounded-lg bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] text-slate-600 dark:text-slate-300"
              aria-label="Open navigation menu"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-xs font-mono text-slate-400 hidden sm:block">Console /</div>
            <div className="text-sm font-semibold text-slate-900 dark:text-white truncate">
              {activeLabel}
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {/* Clickable ED25519 · Chain OK Cryptographic Popover */}
            <div ref={chainRef} className="relative hidden md:block">
              <button
                type="button"
                onClick={() => {
                  setChainPopoverOpen((v) => !v);
                  setNotifOpen(false);
                }}
                aria-expanded={chainPopoverOpen}
                className="inline-flex items-center gap-2 h-8 px-3 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-slate-200/70 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] hover:border-cyan-500/50 text-[11px] font-mono transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    health?.status === "ok" && chainInfo?.valid !== false
                      ? "bg-emerald-500"
                      : "bg-red-500"
                  }`}
                />
                <span className="text-slate-700 dark:text-slate-200">
                  {health?.status === "ok"
                    ? `${health.algorithm.toUpperCase()} · ${chainInfo?.valid !== false ? "Chain OK" : "Tampered"}`
                    : "Proxy Offline"}
                </span>
              </button>

              {chainPopoverOpen && (
                <div
                  role="dialog"
                  aria-label="Cryptographic chain verification details"
                  className="ag-modal-in absolute right-0 mt-2 w-80 ag-glass-popover z-40 p-4 space-y-3"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                      <Link2 className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                      Cryptographic Integrity
                    </div>
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded font-semibold ${
                        chainInfo?.valid !== false
                          ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                          : "bg-red-500/15 text-red-700 dark:text-red-400"
                      }`}
                    >
                      {chainInfo?.valid !== false ? "VERIFIED" : "BROKEN"}
                    </span>
                  </div>

                  <div className="space-y-2 text-[11px] font-mono">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Signature Scheme</span>
                      <span className="text-slate-900 dark:text-white inline-flex items-center gap-1">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                        {(health?.algorithm || "ed25519").toUpperCase()} Active
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Verified Links</span>
                      <span className="text-slate-900 dark:text-white">
                        {chainInfo?.checked_events ?? 0} event(s)
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Last Checked</span>
                      <span className="text-slate-700 dark:text-slate-300">
                        {lastChainCheck || "Just now"}
                      </span>
                    </div>
                    <div className="pt-2 border-t border-slate-100 dark:border-[#1A2333]">
                      <div className="text-[10px] text-slate-500 mb-1">LATEST SHA-256 HEAD HASH</div>
                      <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-[#1F2937] text-[10px] text-cyan-700 dark:text-cyan-300 break-all">
                        {chainInfo?.head_hash || "0".repeat(64)}
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={verifyingChain}
                    onClick={handleReverifyChain}
                    className="w-full h-8 rounded-lg bg-slate-100 dark:bg-[#1A2333] hover:bg-slate-200 dark:hover:bg-[#243044] text-xs font-mono font-medium text-slate-800 dark:text-slate-200 inline-flex items-center justify-center gap-1.5 transition-colors"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${verifyingChain ? "animate-spin" : ""}`} />
                    {verifyingChain ? "Verifying..." : "Re-Verify Chain Now"}
                  </button>
                </div>
              )}
            </div>

            {/* Interactive Security Notifications Bell Popover */}
            <div ref={notifRef} className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setChainPopoverOpen(false);
                }}
                aria-expanded={notifOpen}
                className="relative h-9 w-9 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-slate-200 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] flex items-center justify-center text-slate-600 dark:text-slate-300 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
                aria-label={`Security threat notifications (${unreadAlerts.length} unread)`}
              >
                <Bell className="w-4 h-4" />
                {unreadAlerts.length > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-red-500 text-white text-[10px] font-mono font-bold flex items-center justify-center">
                    {unreadAlerts.length}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div
                  role="dialog"
                  aria-label="Recent blocked threat alerts"
                  className="ag-modal-in absolute right-0 mt-2 w-80 sm:w-96 ag-glass-popover z-40 overflow-hidden"
                >
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-[#1F2937] flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900 dark:text-white">
                        Blocked Threat Alerts
                      </span>
                      {unreadAlerts.length > 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-600 dark:text-red-400 text-[10px] font-mono font-semibold">
                          {unreadAlerts.length} new
                        </span>
                      )}
                    </div>
                    {unreadAlerts.length > 0 && (
                      <button
                        type="button"
                        onClick={markAllRead}
                        className="text-[11px] font-medium text-cyan-700 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
                      >
                        <CheckCheck className="w-3.5 h-3.5" />
                        Mark all read
                      </button>
                    )}
                  </div>

                  {blockedAlerts.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No blocked threats recorded in this session.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-[#1A2333] max-h-72 overflow-y-auto">
                      {blockedAlerts.map((ev) => {
                        const isUnread = !readAlertIds.has(ev.event_id);
                        return (
                          <button
                            key={ev.event_id}
                            type="button"
                            onClick={async () => {
                              setReadAlertIds((prev) => new Set(prev).add(ev.event_id));
                              setNotifOpen(false);
                              try {
                                const detail = await api.traceDetail(ev.trace_id);
                                setSelectedTrace(detail);
                              } catch {
                                setActiveNav("audit");
                              }
                            }}
                            className={`w-full px-4 py-3 text-left hover:bg-slate-50 dark:hover:bg-[#161F31] flex items-start justify-between gap-2.5 transition-colors ${
                              isUnread ? "bg-red-50/40 dark:bg-red-500/5" : ""
                            }`}
                          >
                            <div className="flex items-start gap-2.5 min-w-0">
                              <ShieldAlert className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                              <div className="min-w-0 text-xs font-mono">
                                <div className="text-slate-900 dark:text-white font-medium truncate">
                                  {ev.reason}
                                </div>
                                <div className="text-[11px] text-slate-500 truncate">
                                  {ev.requested_tool} → {ev.requested_resource || "default"}
                                </div>
                              </div>
                            </div>
                            <span className="text-[10px] font-mono text-cyan-700 dark:text-cyan-400 shrink-0 mt-0.5">
                              Inspect →
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Theme Switcher */}
            <button
              type="button"
              onClick={toggleTheme}
              className="h-9 w-9 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-slate-200 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] flex items-center justify-center text-slate-600 dark:text-slate-200 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
              title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              aria-label="Toggle light and dark theme"
            >
              {theme === "dark" ? (
                <Sun className="w-4 h-4 text-amber-400" />
              ) : (
                <Moon className="w-4 h-4 text-cyan-600" />
              )}
            </button>

            {/* Operator Profile */}
            <div className="hidden sm:flex items-center gap-2 h-9 px-3 rounded-lg bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937]">
              <UserCircle2 className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
              <div className="leading-tight">
                <div className="text-xs font-medium text-slate-900 dark:text-white">
                  {user.name}
                </div>
                <div className="text-[10px] font-mono text-emerald-700 dark:text-emerald-400">
                  {user.role}
                </div>
              </div>
            </div>

            {/* Sign Out */}
            <button
              type="button"
              onClick={() => setConfirmLogout(true)}
              className="h-9 px-3 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-red-50 dark:hover:bg-red-500/15 border border-slate-200 dark:border-[#1F2937] hover:border-red-300 dark:hover:border-red-500/40 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-red-700 dark:hover:text-red-300 inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </header>

        {/* Main Workspace Container */}
        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-8 py-8">
          {activeNav === "overview" && (
            <OverviewView
              refreshSignal={refreshSignal}
              onNavigate={handleNavigate}
              onTraceSelect={setSelectedTrace}
              onDataMutated={bumpRefresh}
              notify={notify}
            />
          )}
          {activeNav === "playground" && (
            <PlaygroundView
              onTraceSelect={setSelectedTrace}
              onSimulationComplete={bumpRefresh}
              notify={notify}
            />
          )}
          {activeNav === "tokens" && (
            <TokenStudioView
              refreshSignal={refreshSignal}
              onDataMutated={bumpRefresh}
              notify={notify}
            />
          )}
          {activeNav === "agents" && (
            <AgentMonitorView
              refreshSignal={refreshSignal}
              onNavigate={handleNavigate}
              onTraceSelect={setSelectedTrace}
              onDataMutated={bumpRefresh}
              notify={notify}
            />
          )}
          {activeNav === "audit" && (
            <AuditLatencyView
              refreshSignal={refreshSignal}
              onTraceSelect={setSelectedTrace}
              notify={notify}
            />
          )}
          {activeNav === "tests" && (
            <TestSuiteView refreshSignal={refreshSignal} notify={notify} />
          )}
        </main>
      </div>

      {/* Slide-Over Trace & Token Inspector */}
      <TraceDrawer trace={selectedTrace} onClose={handleCloseTrace} />

      {/* Confirmed Sign Out Modal */}
      <ConfirmDialog
        open={confirmLogout}
        title="Sign Out of AgentGuard?"
        description="Your current HMAC-SHA256 Bearer session token will be immediately revoked server-side and cleared from this browser."
        confirmLabel="Sign Out"
        destructive
        onCancel={handleCancelLogout}
        onConfirm={executeSignOut}
      />

      {/* Toast Notifications */}
      <ToastStack toasts={toasts} onDismiss={dismiss} />
    </div>
  );
};

export default App;
