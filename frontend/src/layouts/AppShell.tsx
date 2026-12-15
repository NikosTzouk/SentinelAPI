import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  CheckCircle2,
  FileSpreadsheet,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldAlert,
  X,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { usePageTransition, useSidebarEntrance } from "../hooks/useMotion";
import { apiRequest } from "../services/api";
import type { HealthStatus } from "../types/api";
import { cn } from "../utils/cn";

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Monitor",
    items: [
      { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
      { to: "/events", label: "Security Events", icon: Activity },
    ],
  },
  {
    title: "Assessment",
    items: [
      { to: "/tests", label: "API Security Tests", icon: FlaskConical },
      { to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
      { to: "/remediation", label: "Remediation", icon: CheckCircle2 },
    ],
  },
  {
    title: "Governance",
    items: [
      { to: "/reports", label: "Reports", icon: FileSpreadsheet },
      { to: "/endpoints", label: "API Endpoints", icon: Network },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

const ROUTE_TITLES: Record<string, string> = {
  "/": "Overview",
  "/tests": "API Security Tests",
  "/vulnerabilities": "Vulnerabilities",
  "/events": "Security Events",
  "/remediation": "Remediation",
  "/reports": "Reports",
  "/endpoints": "API Endpoints",
  "/settings": "Settings",
};

function SentinelLogoMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={cn("h-4 w-4", className)}
    >
      <path
        d="M12 2.75L4.5 5.85V11.6C4.5 16.45 7.68 20.68 12 22C16.32 20.68 19.5 16.45 19.5 11.6V5.85L12 2.75Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M9.2 12.1L11.15 14.05L15.1 9.9"
        stroke="currentColor"
        strokeWidth="1.65"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function getInitials(name?: string | null): string {
  if (!name) return "SA";
  const parts = name.replace(/\(.*?\)/g, "").trim().split(/\s+/);
  return parts
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || "")
    .join("");
}

export function AppShell() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const sidebarRef = useRef<HTMLElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);

  useSidebarEntrance(sidebarRef);
  usePageTransition(contentRef, location.pathname);

  useEffect(() => {
    apiRequest<HealthStatus>("/health")
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const currentSection =
    ROUTE_TITLES[location.pathname] ||
    (location.pathname.startsWith("/vulnerabilities/") ? "Finding Detail" : "Console");

  const renderSidebarBody = (isCompact: boolean) => (
    <>
      {/* Brand Header */}
      <div
        className={cn(
          "flex h-14 items-center border-b border-white/[0.065] px-3.5",
          isCompact ? "justify-center" : "justify-between",
        )}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#6C8CFF]/30 bg-[#6C8CFF]/[0.11] text-[#8CA6FF] shadow-[0_0_20px_-6px_rgba(108,140,255,0.45)]">
            <SentinelLogoMark />
          </div>
          {!isCompact && (
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-[-0.02em] text-[#F1F3F7]">
                SentinelAPI
              </div>
              <div className="truncate font-mono text-[10px] text-[#626D7E]">
                Security Platform
              </div>
            </div>
          )}
        </div>
        {!isCompact && (
          <button
            type="button"
            onClick={() => setCollapsed(true)}
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            className="hidden rounded-md p-1 text-[#626D7E] transition-colors hover:bg-white/[0.05] hover:text-[#F1F3F7] lg:inline-flex"
          >
            <PanelLeftClose className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-4 space-y-5" aria-label="Main Navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.title} className="space-y-1">
            {!isCompact && (
              <div className="px-2.5 pb-1 text-[10px] font-medium uppercase tracking-[0.08em] text-[#626D7E]">
                {group.title}
              </div>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    title={isCompact ? item.label : undefined}
                    className={({ isActive }) =>
                      cn(
                        "group relative flex items-center rounded-lg text-xs font-medium transition-all duration-150",
                        isCompact ? "justify-center px-2 py-2.5" : "gap-2.5 px-2.5 py-2",
                        isActive
                          ? "bg-white/[0.06] text-[#F1F3F7] shadow-[0_1px_0_rgba(255,255,255,0.05)_inset]"
                          : "text-[#929AAA] hover:bg-white/[0.035] hover:text-[#F1F3F7]",
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {isActive && (
                          <span
                            className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-[#6C8CFF]"
                            aria-hidden="true"
                          />
                        )}
                        <Icon
                          className={cn(
                            "h-3.5 w-3.5 shrink-0 transition-colors",
                            isActive
                              ? "text-[#8CA6FF]"
                              : "text-[#626D7E] group-hover:text-[#929AAA]",
                          )}
                        />
                        {!isCompact && <span className="truncate">{item.label}</span>}
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Expand Toggle when Compact */}
      {isCompact && (
        <div className="flex justify-center border-t border-white/[0.06] py-2">
          <button
            type="button"
            onClick={() => setCollapsed(false)}
            aria-label="Expand sidebar"
            title="Expand sidebar"
            className="rounded-md p-1.5 text-[#626D7E] transition-colors hover:bg-white/[0.05] hover:text-[#F1F3F7]"
          >
            <PanelLeftOpen className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Footer Telemetry & User Profile */}
      <div className="border-t border-white/[0.065] p-3 space-y-2.5">
        {health && !isCompact && (
          <div className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-white/[0.025] px-2.5 py-1.5 text-[11px]">
            <span className="flex items-center gap-1.5 text-[#929AAA]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#46C893]" />
              <span className="capitalize">{health.environment}</span>
            </span>
            <span className="font-mono text-[10px] text-[#626D7E]">
              {health.redis_mode === "redis" ? "Redis" : "Embedded"}
            </span>
          </div>
        )}

        {user && (
          <div
            className={cn(
              "rounded-xl border border-white/[0.07] bg-white/[0.028] transition-colors",
              isCompact ? "p-2 flex flex-col items-center gap-2" : "p-2.5",
            )}
          >
            <div className={cn("flex items-center", isCompact ? "justify-center" : "gap-2.5")}>
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-white/[0.09] bg-[#141923] font-mono text-[10px] font-semibold text-[#9AB4FF]">
                {getInitials(user.full_name)}
              </div>
              {!isCompact && (
                <div className="min-w-0 flex-1">
                  <div className="truncate text-xs font-medium text-[#F1F3F7]">
                    {user.full_name}
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5">
                    <span className="truncate font-mono text-[10px] text-[#929AAA]">
                      {user.role}
                    </span>
                    {user.mfa_enabled && (
                      <span className="rounded bg-[#46C893]/[0.14] px-1 py-px font-mono text-[9px] font-medium text-[#7BE0B5]">
                        MFA
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => void logout()}
              title="Sign Out"
              className={cn(
                "flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.07] bg-white/[0.02] text-[11px] font-medium text-[#929AAA] transition-all hover:border-white/[0.14] hover:bg-white/[0.06] hover:text-[#F1F3F7]",
                isCompact ? "h-7 w-7 p-0" : "mt-2.5 h-7 w-full px-2.5",
              )}
            >
              <LogOut className="h-3 w-3 shrink-0" />
              {!isCompact && <span>Sign Out</span>}
            </button>
          </div>
        )}
      </div>
    </>
  );

  return (
    <div className="sentinel-atmosphere flex min-h-screen text-[#F1F3F7]">
      {/* Desktop Sidebar */}
      <aside
        ref={sidebarRef}
        className={cn(
          "fixed inset-y-0 left-0 z-30 hidden flex-col border-r border-white/[0.07] bg-[#0B0E15]/[0.92] backdrop-blur-xl transition-[width] duration-200 ease-out lg:flex",
          collapsed ? "w-[68px]" : "w-[236px]",
        )}
      >
        {renderSidebarBody(collapsed)}
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="fixed inset-0 bg-[#05070B]/75 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="fixed inset-y-0 left-0 z-10 flex w-[256px] flex-col border-r border-white/[0.08] bg-[#0B0E15]/95 backdrop-blur-xl">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation"
              className="absolute right-3 top-3.5 rounded-md p-1 text-[#929AAA] hover:bg-white/[0.06] hover:text-[#F1F3F7]"
            >
              <X className="h-4 w-4" />
            </button>
            {renderSidebarBody(false)}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div
        className={cn(
          "relative z-10 flex min-w-0 flex-1 flex-col transition-[padding] duration-200 ease-out",
          collapsed ? "lg:pl-[68px]" : "lg:pl-[236px]",
        )}
      >
        {/* Minimal Context Topbar */}
        <div className="sticky top-0 z-20 flex h-12 items-center justify-between border-b border-white/[0.06] bg-[#090B10]/78 px-4 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-white/[0.08] bg-white/[0.03] p-1.5 text-[#929AAA] hover:text-[#F1F3F7] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs">
              <span className="hidden text-[#626D7E] sm:inline">SentinelAPI</span>
              <span className="hidden text-[#626D7E]/60 sm:inline">/</span>
              <span className="font-medium text-[#F1F3F7]">{currentSection}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 text-[11px] text-[#929AAA]">
            {health && (
              <span className="hidden items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.03] px-2.5 py-0.5 font-mono text-[10px] sm:inline-flex">
                <span className="h-1.5 w-1.5 rounded-full bg-[#46C893]" />
                v{health.version}
              </span>
            )}
            <span className="font-mono text-[10px] text-[#626D7E]">
              {new Date().toLocaleDateString("en-US", {
                month: "short",
                day: "2-digit",
                year: "numeric",
              })}
            </span>
          </div>
        </div>

        {/* Page Outlet with Smooth Entrance */}
        <main className="flex-1 min-w-0">
          <div ref={contentRef} className="mx-auto max-w-[1320px] px-4 py-6 sm:px-6 lg:px-8">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
