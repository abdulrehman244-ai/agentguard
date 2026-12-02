import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bell,
  Bot,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Shield,
  ShieldAlert,
  Sun,
  UserCircle2,
  X,
} from "lucide-react";
import {
  api,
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
import { ConfirmDialog, ToastStack, useToasts } from "./components/ui";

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
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [blockedAlerts, setBlockedAlerts] = useState<AuditEvent[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState(false);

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

  const refreshShellTelemetry = useCallback(async () => {
    if (!user) return;
    try {
      const [h, blocked] = await Promise.all([
        api.health(),
        api.audit({ verdict: "BLOCKED" }),
      ]);
      setHealth(h);
      setBlockedAlerts(blocked.events.slice(0, 6));
    } catch {
      setHealth(null);
    }
  }, [user]);

  useEffect(() => {
    refreshShellTelemetry();
  }, [refreshShellTelemetry, refreshSignal]);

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
      notify("Signed out", "info", "Session Bearer token revoked server-side.");
    }
  };

  const bumpRefresh = () => setRefreshSignal((n) => n + 1);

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
            className={`w-full h-9 px-3 rounded-lg text-xs font-medium flex items-center gap-2.5 transition-colors ${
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
    <div className="min-h-screen bg-slate-100 dark:bg-[#0B0F19] text-slate-900 dark:text-slate-100 flex transition-colors duration-200">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-60 shrink-0 bg-white dark:bg-[#0E1422] border-r border-slate-200 dark:border-[#1F2937] sticky top-0 h-screen">
        {/* Sidebar Brand */}
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-200 dark:border-[#1F2937]">
          <img
            src="/assets/logo.png"
            alt="AgentGuard"
            className="w-8 h-8 rounded-lg border border-slate-200 dark:border-[#243044] object-cover"
          />
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white leading-tight">
              AgentGuard
            </div>
            <div className="text-[10px] font-mono text-slate-500">Security Proxy Console</div>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-3 overflow-y-auto space-y-2" aria-label="Primary navigation">
          {renderNavSection("Monitor")}
          {renderNavSection("Security Labs")}
        </nav>

        {/* Sidebar Footer: Live Proxy Telemetry */}
        <div className="p-4 border-t border-slate-200 dark:border-[#1F2937] text-[11px] font-mono space-y-1.5">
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
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Navigation Bar */}
        <header className="sticky top-0 z-30 h-16 bg-white/95 dark:bg-[#0E1422]/95 backdrop-blur border-b border-slate-200 dark:border-[#1F2937] px-4 sm:px-8 flex items-center justify-between gap-4">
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
            {/* Live Proxy Status Pill */}
            <div className="hidden md:inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] text-[11px] font-mono">
              <span
                className={`w-2 h-2 rounded-full ${
                  health?.status === "ok" ? "bg-emerald-500" : "bg-red-500"
                }`}
              />
              <span className="text-slate-600 dark:text-slate-300">
                {health?.status === "ok"
                  ? `${health.algorithm.toUpperCase()} · ${health.audit_chain_valid ? "Chain OK" : "Tampered"}`
                  : "Proxy Offline"}
              </span>
            </div>

            {/* Real Security Notifications Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((v) => !v)}
                className="relative h-9 w-9 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-slate-200 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] flex items-center justify-center text-slate-600 dark:text-slate-300 transition-colors"
                aria-label="Security threat notifications"
              >
                <Bell className="w-4 h-4" />
                {blockedAlerts.length > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-red-500 text-white text-[10px] font-mono font-bold flex items-center justify-center">
                    {blockedAlerts.length}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937] shadow-2xl z-40 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-[#1F2937] flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      Blocked Threat Alerts
                    </span>
                    <button
                      type="button"
                      onClick={() => setNotifOpen(false)}
                      className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  {blockedAlerts.length === 0 ? (
                    <div className="p-5 text-center text-xs text-slate-500">
                      No blocked threats recorded in this session.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-[#1A2333] max-h-72 overflow-y-auto">
                      {blockedAlerts.map((ev) => (
                        <button
                          key={ev.event_id}
                          type="button"
                          onClick={async () => {
                            setNotifOpen(false);
                            try {
                              const detail = await api.traceDetail(ev.trace_id);
                              setSelectedTrace(detail);
                            } catch {
                              setActiveNav("audit");
                            }
                          }}
                          className="w-full px-4 py-3 text-left hover:bg-slate-50 dark:hover:bg-[#161F31] flex items-start gap-2.5"
                        >
                          <ShieldAlert className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                          <div className="min-w-0 text-xs font-mono">
                            <div className="text-slate-900 dark:text-white font-medium truncate">
                              {ev.reason}
                            </div>
                            <div className="text-[11px] text-slate-500 truncate">
                              {ev.requested_tool} → {ev.requested_resource || "default"}
                            </div>
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Theme Switcher */}
            <button
              type="button"
              onClick={toggleTheme}
              className="h-9 w-9 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-slate-200 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] flex items-center justify-center text-slate-600 dark:text-slate-200 transition-colors"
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
              className="h-9 px-3 rounded-lg bg-slate-100 dark:bg-[#111827] hover:bg-red-50 dark:hover:bg-red-500/15 border border-slate-200 dark:border-[#1F2937] hover:border-red-300 dark:hover:border-red-500/40 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-red-700 dark:hover:text-red-300 inline-flex items-center gap-1.5 transition-colors"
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
              onNavigate={(tab) => setActiveNav(tab)}
              onTraceSelect={(trace) => setSelectedTrace(trace)}
              onDataMutated={bumpRefresh}
              notify={notify}
            />
          )}
          {activeNav === "playground" && (
            <PlaygroundView
              onTraceSelect={(trace) => setSelectedTrace(trace)}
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
              onNavigate={(tab) => setActiveNav(tab)}
              onTraceSelect={(trace) => setSelectedTrace(trace)}
              notify={notify}
            />
          )}
          {activeNav === "audit" && (
            <AuditLatencyView
              refreshSignal={refreshSignal}
              onTraceSelect={(trace) => setSelectedTrace(trace)}
              notify={notify}
            />
          )}
          {activeNav === "tests" && (
            <TestSuiteView refreshSignal={refreshSignal} notify={notify} />
          )}
        </main>
      </div>

      {/* Slide-Over Trace & Token Inspector */}
      <TraceDrawer trace={selectedTrace} onClose={() => setSelectedTrace(null)} />

      {/* Confirmed Sign Out Modal */}
      <ConfirmDialog
        open={confirmLogout}
        title="Sign Out of AgentGuard?"
        description="Your current HMAC-SHA256 Bearer session token will be immediately revoked server-side and cleared from this browser."
        confirmLabel="Sign Out"
        destructive
        onCancel={() => setConfirmLogout(false)}
        onConfirm={executeSignOut}
      />

      {/* Toast Notifications */}
      <ToastStack toasts={toasts} onDismiss={dismiss} />
    </div>
  );
};

export default App;
