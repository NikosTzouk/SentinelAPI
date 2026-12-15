import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  FlaskConical,
  Network,
  Play,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useAuth } from "../hooks/useAuth";
import { useStaggerEntrance } from "../hooks/useMotion";
import { apiRequest } from "../services/api";
import type { DashboardOverview } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  AlertBanner,
  AnimatedNumber,
  Button,
  Card,
  EmptyState,
  InteractiveCard,
  MethodBadge,
  PageHeader,
  SeverityBadge,
  SkeletonBlock,
  StatusBadge,
} from "../components/ui/primitives";

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#E56472",
  High: "#EA8857",
  Medium: "#E5AD55",
  Low: "#6C8CFF",
  Informational: "#5C6678",
};

interface CustomTooltipProps {
  active?: boolean;
  label?: string;
  payload?: Array<{
    name?: string;
    value?: number;
    color?: string;
  }>;
}

function GlassChartTooltip({ active, label, payload }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-xl border border-white/[0.1] bg-[#10141E]/95 px-3 py-2 text-xs shadow-glass backdrop-blur-xl">
      <div className="mb-1.5 font-medium text-[#F1F3F7]">{label}</div>
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4 text-[11px]">
            <span className="flex items-center gap-1.5 text-[#929AAA]">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color || "#6C8CFF" }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-semibold text-[#F1F3F7]">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function OverviewPage() {
  const { user } = useAuth();
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningBaseline, setRunningBaseline] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const dashboardRef = useRef<HTMLDivElement>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiRequest<DashboardOverview>("/dashboard/overview");
      setData(resp);
      setLastUpdated(new Date().toISOString());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard telemetry.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const hasData = Boolean(data);
  useStaggerEntrance(dashboardRef, "[data-kpi-card]", hasData, {
    duration: 420,
    staggerMs: 45,
    translateY: 10,
  });
  useStaggerEntrance(dashboardRef, "[data-chart-panel]", hasData, {
    duration: 460,
    staggerMs: 65,
    translateY: 12,
    delay: 120,
  });
  useStaggerEntrance(dashboardRef, "[data-activity-panel]", hasData, {
    duration: 460,
    staggerMs: 55,
    translateY: 12,
    delay: 200,
  });

  const canRunTests = user?.role === "Administrator" || user?.role === "Security Analyst";

  const handleQuickVerificationRun = async () => {
    setRunningBaseline(true);
    setError(null);
    try {
      await apiRequest("/security/tests/run", {
        method: "POST",
        body: JSON.stringify({ include_training_fixture_tests: true }),
      });
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Security test run failed.");
    } finally {
      setRunningBaseline(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div className="space-y-2">
            <SkeletonBlock className="h-6 w-52" />
            <SkeletonBlock className="h-3.5 w-80" />
          </div>
          <div className="flex gap-2">
            <SkeletonBlock className="h-8 w-24" />
            <SkeletonBlock className="h-8 w-44" />
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Card key={i} className="p-5 space-y-3">
              <SkeletonBlock className="h-3.5 w-28" />
              <SkeletonBlock className="h-8 w-20" />
              <SkeletonBlock className="h-3 w-40" />
            </Card>
          ))}
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card className="p-5">
            <SkeletonBlock className="h-60 w-full" />
          </Card>
          <Card className="p-5">
            <SkeletonBlock className="h-60 w-full" />
          </Card>
        </div>
      </div>
    );
  }

  const m = data?.metrics;

  const postureStatus = !m
    ? null
    : m.critical_vulnerabilities > 0
      ? { label: "Critical Findings Open", tone: "bg-[#E56472]/[0.12] text-[#F495A0] border-[#E56472]/25", dot: "bg-[#E56472]" }
      : m.open_vulnerabilities > 0
        ? { label: "Remediation Active", tone: "bg-[#E5AD55]/[0.12] text-[#F1C980] border-[#E5AD55]/25", dot: "bg-[#E5AD55]" }
        : { label: "Posture Verified", tone: "bg-[#46C893]/[0.12] text-[#7BE0B5] border-[#46C893]/25", dot: "bg-[#46C893]" };

  return (
    <div ref={dashboardRef} className="space-y-6">
      {/* Header */}
      <PageHeader
        title="Security Posture Overview"
        description="Live telemetry aggregated from executable HTTP security tests, vulnerability tracking, and real-time event sensors."
        badge={
          postureStatus && (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${postureStatus.tone}`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${postureStatus.dot}`} />
              {postureStatus.label}
            </span>
          )
        }
        actions={
          <>
            {lastUpdated && (
              <span className="hidden font-mono text-[10px] text-[#626D7E] md:inline">
                Updated {formatTimestamp(lastUpdated)}
              </span>
            )}
            <Button variant="secondary" onClick={() => void loadOverview()} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
            {canRunTests && (
              <Button onClick={() => void handleQuickVerificationRun()} disabled={runningBaseline}>
                <Play className="h-3.5 w-3.5" />
                {runningBaseline ? "Executing 19 Tests..." : "Run Full Security Assessment"}
              </Button>
            )}
          </>
        }
      />

      {error && (
        <AlertBanner variant="error" onDismiss={() => setError(null)}>
          {error}
        </AlertBanner>
      )}

      {/* Primary KPI Grid — Subtle 3D Glass Cards */}
      {m && (
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
          {/* Card 1: Overall Security Score */}
          <InteractiveCard data-kpi-card className="p-4.5 p-5">
            <div className="flex items-center justify-between text-xs text-[#929AAA]">
              <span>Overall Security Score</span>
              <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-[#6C8CFF]/20 bg-[#6C8CFF]/[0.08] text-[#8CA6FF]">
                <ShieldCheck className="h-3.5 w-3.5" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline gap-1.5">
              <AnimatedNumber
                value={m.security_score}
                className="font-mono text-[28px] font-semibold leading-none tracking-tight text-[#F1F3F7]"
              />
              <span className="font-mono text-xs text-[#626D7E]">/ 100</span>
            </div>
            <div className="mt-3 h-1 w-full overflow-hidden rounded-full bg-white/[0.06]">
              <div
                className="h-full rounded-full bg-[#6C8CFF] transition-all duration-500"
                style={{ width: `${Math.min(100, Math.max(0, m.security_score))}%` }}
              />
            </div>
            <div className="mt-2 text-[11px] text-[#626D7E]">
              Remediation progress:{" "}
              <span className="text-[#929AAA]">{m.remediation_progress_pct}% verified</span>
            </div>
          </InteractiveCard>

          {/* Card 2: Total API Endpoints */}
          <InteractiveCard data-kpi-card className="p-5">
            <div className="flex items-center justify-between text-xs text-[#929AAA]">
              <span>Monitored API Endpoints</span>
              <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-white/[0.08] bg-white/[0.03] text-[#929AAA]">
                <Network className="h-3.5 w-3.5" />
              </div>
            </div>
            <div className="mt-3">
              <AnimatedNumber
                value={m.total_endpoints}
                className="font-mono text-[28px] font-semibold leading-none tracking-tight text-[#F1F3F7]"
              />
            </div>
            <div className="mt-4 flex items-center justify-between text-[11px] text-[#626D7E]">
              <span>{m.registered_security_tests} registered security test cases</span>
            </div>
          </InteractiveCard>

          {/* Card 3: Security Tests Executed (Pass / Fail) */}
          <InteractiveCard data-kpi-card className="p-5">
            <div className="flex items-center justify-between text-xs text-[#929AAA]">
              <span>Security Tests (Pass / Fail)</span>
              <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-[#46C893]/20 bg-[#46C893]/[0.08] text-[#7BE0B5]">
                <FlaskConical className="h-3.5 w-3.5" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline gap-2 font-mono text-[28px] font-semibold leading-none tracking-tight tabular-nums">
              <AnimatedNumber value={m.passed_tests} className="text-[#46C893]" />
              <span className="text-lg font-normal text-[#626D7E]">/</span>
              <AnimatedNumber
                value={m.failed_tests}
                className={m.failed_tests > 0 ? "text-[#E56472]" : "text-[#929AAA]"}
              />
            </div>
            <div className="mt-4 text-[11px] text-[#626D7E]">
              {m.last_run_total_tests > 0
                ? `Last run: ${m.last_run_total_tests} executed (${m.skipped_tests} skipped)`
                : "No assessment run yet — click Run above"}
            </div>
          </InteractiveCard>

          {/* Card 4: Open & Critical Vulnerabilities */}
          <InteractiveCard data-kpi-card className="p-5">
            <div className="flex items-center justify-between text-xs text-[#929AAA]">
              <span>Open / Critical Vulnerabilities</span>
              <div
                className={`flex h-7 w-7 items-center justify-center rounded-lg border ${
                  m.critical_vulnerabilities > 0
                    ? "border-[#E56472]/25 bg-[#E56472]/[0.09] text-[#F495A0]"
                    : "border-[#E5AD55]/20 bg-[#E5AD55]/[0.08] text-[#F1C980]"
                }`}
              >
                <AlertTriangle className="h-3.5 w-3.5" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline gap-2 font-mono text-[28px] font-semibold leading-none tracking-tight tabular-nums">
              <AnimatedNumber
                value={m.open_vulnerabilities}
                className={m.open_vulnerabilities > 0 ? "text-[#E5AD55]" : "text-[#F1F3F7]"}
              />
              <span className="font-sans text-xs font-normal text-[#626D7E]">open</span>
              <span className="text-sm font-medium text-[#E56472]">
                ({m.critical_vulnerabilities} crit)
              </span>
            </div>
            <div className="mt-4 text-[11px] text-[#626D7E]">
              {m.security_events_total} recorded security audit events
            </div>
          </InteractiveCard>
        </div>
      )}

      {/* Charts Row */}
      {data && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card data-chart-panel className="p-5">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
                  Vulnerability Severity Distribution
                </h2>
                <p className="mt-0.5 text-[11px] text-[#626D7E]">
                  Findings grouped by CVSS v3.1 severity tier
                </p>
              </div>
              <Link
                to="/vulnerabilities"
                className="inline-flex items-center gap-1 text-xs font-medium text-[#8CA6FF] transition-colors hover:text-[#A9BDFF]"
              >
                View All
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.severity_distribution}
                  margin={{ top: 6, right: 8, left: -20, bottom: 0 }}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="rgba(255,255,255,0.055)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="severity"
                    axisLine={false}
                    tickLine={false}
                    tick={{ fill: "#626D7E", fontSize: 11 }}
                  />
                  <YAxis
                    allowDecimals={false}
                    axisLine={false}
                    tickLine={false}
                    tick={{ fill: "#626D7E", fontSize: 11 }}
                  />
                  <Tooltip
                    cursor={{ fill: "rgba(255,255,255,0.03)" }}
                    content={<GlassChartTooltip />}
                  />
                  <Bar
                    dataKey="count"
                    name="Total Findings"
                    radius={[6, 6, 0, 0]}
                    maxBarSize={42}
                    animationDuration={550}
                  >
                    {data.severity_distribution.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_COLORS[entry.severity] || "#6C8CFF"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card data-chart-panel className="p-5">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
                  Security Test Results by Category
                </h2>
                <p className="mt-0.5 text-[11px] text-[#626D7E]">
                  Passed, failed, and skipped controls per OWASP domain
                </p>
              </div>
              <Link
                to="/tests"
                className="inline-flex items-center gap-1 text-xs font-medium text-[#8CA6FF] transition-colors hover:text-[#A9BDFF]"
              >
                Open Test Runner
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
            {data.test_results_by_category.length === 0 ? (
              <EmptyState
                icon={<FlaskConical className="h-4 w-4" />}
                title="No automated run recorded yet"
                description="Execute the baseline HTTP verification suite to populate category coverage."
                action={
                  canRunTests ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void handleQuickVerificationRun()}
                      disabled={runningBaseline}
                    >
                      Execute Baseline Suite
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={data.test_results_by_category}
                    margin={{ top: 6, right: 8, left: -20, bottom: 0 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="rgba(255,255,255,0.055)"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="category"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "#626D7E", fontSize: 10 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "#626D7E", fontSize: 11 }}
                    />
                    <Tooltip
                      cursor={{ fill: "rgba(255,255,255,0.03)" }}
                      content={<GlassChartTooltip />}
                    />
                    <Bar
                      dataKey="passed"
                      stackId="a"
                      name="Passed"
                      fill="#46C893"
                      maxBarSize={38}
                      animationDuration={550}
                    />
                    <Bar
                      dataKey="failed"
                      stackId="a"
                      name="Failed"
                      fill="#E56472"
                      maxBarSize={38}
                      animationDuration={550}
                    />
                    <Bar
                      dataKey="skipped"
                      stackId="a"
                      name="Skipped"
                      fill="#4B5568"
                      radius={[5, 5, 0, 0]}
                      maxBarSize={38}
                      animationDuration={550}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* Activity Panels: Recent Findings, Security Events, and Remediation Verification */}
      {data && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {/* Recent Findings */}
          <Card data-activity-panel className="flex flex-col p-5">
            <div className="mb-3.5 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-xs font-semibold tracking-tight text-[#F1F3F7]">
                <ShieldAlert className="h-3.5 w-3.5 text-[#E5AD55]" />
                Recent Findings
              </h2>
              <Link
                to="/vulnerabilities"
                className="text-[11px] font-medium text-[#8CA6FF] transition-colors hover:text-[#A9BDFF]"
              >
                Manage
              </Link>
            </div>
            {data.recent_findings.length === 0 ? (
              <p className="py-10 text-center text-xs leading-relaxed text-[#626D7E]">
                No vulnerability findings opened. Controls are passing or enable training fixtures
                in Settings to test detection.
              </p>
            ) : (
              <div className="space-y-2">
                {data.recent_findings.map((f) => (
                  <Link
                    key={f.id}
                    to={`/vulnerabilities/${f.id}`}
                    className="group block rounded-lg border border-white/[0.06] bg-[#090B10]/55 p-3 transition-all hover:border-white/[0.13] hover:bg-white/[0.03]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-[#8CA6FF] group-hover:text-[#A9BDFF]">
                        {f.finding_code}
                      </span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <div className="mt-1.5 truncate text-xs font-medium text-[#F1F3F7]">
                      {f.title}
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[10px] text-[#626D7E]">
                        {f.affected_endpoint}
                      </span>
                      <StatusBadge status={f.status} verified={f.is_technically_verified} />
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </Card>

          {/* Recent Security Events */}
          <Card data-activity-panel className="flex flex-col p-5">
            <div className="mb-3.5 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-xs font-semibold tracking-tight text-[#F1F3F7]">
                <Activity className="h-3.5 w-3.5 text-[#8CA6FF]" />
                Recent Security Events
              </h2>
              <Link
                to="/events"
                className="text-[11px] font-medium text-[#8CA6FF] transition-colors hover:text-[#A9BDFF]"
              >
                Event Log
              </Link>
            </div>
            {data.recent_events.length === 0 ? (
              <p className="py-10 text-center text-xs text-[#626D7E]">
                No recent security audit events recorded.
              </p>
            ) : (
              <div className="space-y-2">
                {data.recent_events.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-white/[0.06] bg-[#090B10]/55 p-3 text-xs transition-colors hover:border-white/[0.11]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-medium text-[#F1F3F7]">
                        {ev.event_type}
                      </span>
                      <SeverityBadge severity={ev.severity} />
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-[#929AAA]">
                      {ev.description}
                    </p>
                    <div className="mt-2 flex items-center justify-between gap-2 text-[10px] text-[#626D7E]">
                      <span className="flex items-center gap-1.5 min-w-0">
                        <MethodBadge method={ev.http_method} />
                        <span className="truncate font-mono">{ev.endpoint}</span>
                      </span>
                      <span className="shrink-0 font-mono">{formatTimestamp(ev.created_at)}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* Remediation Verification Activity */}
          <Card data-activity-panel className="flex flex-col p-5">
            <div className="mb-3.5 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-xs font-semibold tracking-tight text-[#F1F3F7]">
                <CheckCircle2 className="h-3.5 w-3.5 text-[#46C893]" />
                Remediation Activity
              </h2>
              <Link
                to="/remediation"
                className="text-[11px] font-medium text-[#8CA6FF] transition-colors hover:text-[#A9BDFF]"
              >
                Workflow
              </Link>
            </div>
            {data.remediation_activity.length === 0 ? (
              <p className="py-10 text-center text-xs leading-relaxed text-[#626D7E]">
                No remediation verification retests executed yet.
              </p>
            ) : (
              <div className="space-y-2">
                {data.remediation_activity.map((act) => (
                  <div
                    key={act.id}
                    className="rounded-lg border border-white/[0.06] bg-[#090B10]/55 p-3 text-xs transition-colors hover:border-white/[0.11]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] font-semibold text-[#8CA6FF]">
                        {act.verification_type}
                      </span>
                      <span className="font-mono text-[10px] text-[#929AAA]">
                        {act.previous_status} → {act.new_status}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-[#D6DBE5]">
                      {act.evidence_summary}
                    </p>
                    <div className="mt-1.5 font-mono text-[10px] text-[#626D7E]">
                      {formatTimestamp(act.verified_at)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
