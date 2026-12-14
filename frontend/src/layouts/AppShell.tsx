import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  CheckCircle2,
  FileSpreadsheet,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Network,
  Settings,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { HealthStatus } from "../types/api";
import { cn } from "../utils/cn";
import { Button } from "../components/ui/primitives";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/tests", label: "API Security Tests", icon: FlaskConical },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
  { to: "/events", label: "Security Events", icon: Activity },
  { to: "/remediation", label: "Remediation", icon: CheckCircle2 },
  { to: "/reports", label: "Reports", icon: FileSpreadsheet },
  { to: "/endpoints", label: "API Endpoints", icon: Network },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function AppShell() {
  const { user, logout } = useAuth();
  const [health, setHealth] = useState<HealthStatus | null>(null);

  useEffect(() => {
    apiRequest<HealthStatus>("/health")
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  return (
    <div className="flex min-h-screen bg-[#07090e] text-slate-100">
      {/* Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 flex w-60 flex-col border-r border-slate-800/80 bg-[#0a0d14]">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-800/80 px-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">SentinelAPI</div>
            <div className="font-mono text-[10px] text-slate-400">API Security Platform</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 px-2.5 py-3" aria-label="Main Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
                    isActive
                      ? "bg-sky-500/12 text-sky-300 border border-sky-500/25"
                      : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-100 border border-transparent",
                  )
                }
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        {/* Footer User & Telemetry Box */}
        <div className="border-t border-slate-800/80 p-3 space-y-2.5">
          {health && (
            <div className="flex items-center justify-between rounded border border-slate-800/90 bg-[#0d111a] px-2.5 py-1.5 text-[11px]">
              <span className="flex items-center gap-1.5 text-slate-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                {health.environment}
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                {health.redis_mode === "redis" ? "Redis" : "Redis (Embedded)"}
              </span>
            </div>
          )}

          {user && (
            <div className="rounded-md border border-slate-800/90 bg-[#0d111a] p-2.5">
              <div className="truncate text-xs font-medium text-slate-100">{user.full_name}</div>
              <div className="mt-0.5 flex items-center justify-between">
                <span className="inline-flex items-center rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                  {user.role}
                </span>
                {user.mfa_enabled && (
                  <span className="font-mono text-[10px] text-emerald-400">MFA ON</span>
                )}
              </div>
              <Button
                variant="outline"
                size="sm"
                className="mt-2.5 w-full text-xs"
                onClick={() => void logout()}
              >
                <LogOut className="h-3 w-3" />
                Sign Out
              </Button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <main className="pl-60 flex-1 min-w-0">
        <div className="mx-auto max-w-7xl px-6 py-6">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
