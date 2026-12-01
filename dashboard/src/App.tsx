import React, { useEffect, useState } from "react";
import {
  Activity,
  FlaskConical,
  KeyRound,
  LogOut,
  Moon,
  Shield,
  Sun,
  UserCircle2,
} from "lucide-react";
import {
  api,
  AuthResponse,
  ExecutionResult,
  getStoredToken,
  setStoredToken,
  UserProfile,
} from "./api";
import { useTheme } from "./theme";
import { AuthScreen } from "./components/AuthScreen";
import { PlaygroundView } from "./components/PlaygroundView";
import { TokenStudioView } from "./components/TokenStudioView";
import { AuditLatencyView } from "./components/AuditLatencyView";
import { TestSuiteView } from "./components/TestSuiteView";
import { TraceDrawer } from "./components/TraceDrawer";

type TabId = "playground" | "tokens" | "audit" | "tests";

const TABS: Array<{ id: TabId; label: string; icon: React.ReactNode }> = [
  { id: "playground", label: "Attack Playground", icon: <Shield className="w-4 h-4" /> },
  { id: "tokens", label: "Token Studio", icon: <KeyRound className="w-4 h-4" /> },
  { id: "audit", label: "Audit & Latency", icon: <Activity className="w-4 h-4" /> },
  { id: "tests", label: "Test Suite", icon: <FlaskConical className="w-4 h-4" /> },
];

export const App: React.FC = () => {
  const { theme, toggleTheme } = useTheme();
  const [user, setUser] = useState<UserProfile | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [activeTab, setActiveTab] = useState<TabId>("playground");
  const [selectedTrace, setSelectedTrace] = useState<ExecutionResult | null>(null);
  const [refreshSignal, setRefreshSignal] = useState(0);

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

  const handleAuthenticated = (auth: AuthResponse, remember = true) => {
    setStoredToken(auth.access_token, remember);
    setUser(auth.user);
  };

  const handleSignOut = async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session even if token already expired
    } finally {
      setStoredToken(null);
      setUser(null);
      setSelectedTrace(null);
    }
  };

  if (bootstrapping) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F19] flex items-center justify-center text-sm font-mono text-cyan-600 dark:text-cyan-400">
        Verifying AgentGuard session...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        onAuthenticated={handleAuthenticated}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F19] text-slate-900 dark:text-slate-100 flex flex-col transition-colors duration-200">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 bg-white/95 dark:bg-[#0E1422]/95 backdrop-blur border-b border-slate-200 dark:border-[#1F2937]">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img
              src="/assets/logo.png"
              alt="AgentGuard"
              className="w-8 h-8 rounded-lg border border-cyan-500/30 object-cover"
            />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-slate-900 dark:text-white tracking-tight">
                  AgentGuard
                </span>
                <span className="hidden sm:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30">
                  PROXY ACTIVE
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-500 hidden sm:block">
                Capability Security Console
              </div>
            </div>
          </div>

          {/* 4 Focused Navigation Tabs */}
          <nav className="flex items-center gap-1 bg-slate-100 dark:bg-[#0B0F19] p-1 rounded-xl border border-slate-200 dark:border-[#1F2937]">
            {TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
                    active
                      ? "bg-white dark:bg-[#161F31] text-cyan-700 dark:text-cyan-300 border border-cyan-500/40 dark:border-cyan-500/30 shadow-sm"
                      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 border border-transparent"
                  }`}
                >
                  {tab.icon}
                  <span className="hidden md:inline">{tab.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Theme Toggle, Active User Badge & Sign Out */}
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={toggleTheme}
              className="p-2 rounded-xl bg-slate-100 dark:bg-[#111827] hover:bg-slate-200 dark:hover:bg-[#161F31] border border-slate-200 dark:border-[#1F2937] text-slate-700 dark:text-slate-200 transition"
              title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              aria-label="Toggle light and dark theme"
            >
              {theme === "dark" ? (
                <Sun className="w-4 h-4 text-amber-400" />
              ) : (
                <Moon className="w-4 h-4 text-cyan-600" />
              )}
            </button>

            <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-[#1F2937]">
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

            <button
              type="button"
              onClick={handleSignOut}
              className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-[#111827] hover:bg-red-50 dark:hover:bg-red-500/15 border border-slate-200 dark:border-[#1F2937] hover:border-red-300 dark:hover:border-red-500/40 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-red-700 dark:hover:text-red-300 flex items-center gap-1.5 transition"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === "playground" && (
          <PlaygroundView
            onTraceSelect={(trace) => setSelectedTrace(trace)}
            onSimulationComplete={() => setRefreshSignal((n) => n + 1)}
          />
        )}
        {activeTab === "tokens" && <TokenStudioView />}
        {activeTab === "audit" && (
          <AuditLatencyView
            refreshSignal={refreshSignal}
            onTraceSelect={(trace) => setSelectedTrace(trace)}
          />
        )}
        {activeTab === "tests" && <TestSuiteView refreshSignal={refreshSignal} />}
      </main>

      {/* Slide-Over Trace & Token Inspector */}
      <TraceDrawer trace={selectedTrace} onClose={() => setSelectedTrace(null)} />
    </div>
  );
};

export default App;
