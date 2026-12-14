import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  Network,
  Play,
  RefreshCw,
  ShieldCheck,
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
import { apiRequest } from "../services/api";
import type { DashboardOverview } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import { Button, Card, MethodBadge, SeverityBadge, StatusBadge } from "../components/ui/primitives";

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#f43f5e",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#38bdf8",
  Informational: "#64748b",
};

export function OverviewPage() {
  const { user } = useAuth();
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningBaseline, setRunningBaseline] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiRequest<DashboardOverview>("/dashboard/overview");
      setData(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard telemetry.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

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
      <div className="py-16 text-center text-xs text-slate-400">
        Loading security posture telemetry...
      </div>
    );
  }

  const m = data?.metrics;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">
            Security Posture Overview
          </h1>
          <p className="text-xs text-slate-400">
            Live telemetry aggregated from executable HTTP security tests, vulnerability tracking,
            and event sensors.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={() => void loadOverview()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          {canRunTests && (
            <Button onClick={() => void handleQuickVerificationRun()} disabled={runningBaseline}>
              <Play className="h-3.5 w-3.5" />
              {runningBaseline ? "Executing 19 Tests..." : "Run Full Security Assessment"}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Primary KPI Grid (All 8 mandatory Overview metrics) */}
      {m && (
        <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
          <Card className="p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Overall Security Score</span>
              <ShieldCheck className="h-4 w-4 text-sky-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-1.5">
              <span className="font-mono text-2xl font-semibold tabular-nums text-white">
                {m.security_score}
              </span>
              <span className="text-xs text-slate-500">/ 100</span>
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              Remediation progress: {m.remediation_progress_pct}% verified
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Monitored API Endpoints</span>
              <Network className="h-4 w-4 text-slate-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-white">
              {m.total_endpoints}
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              {m.registered_security_tests} registered security test cases
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Security Tests (Pass / Fail)</span>
              <FlaskConical className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono text-2xl font-semibold tabular-nums">
              <span className="text-emerald-400">{m.passed_tests}</span>
              <span className="text-slate-600">/</span>
              <span className={m.failed_tests > 0 ? "text-rose-400" : "text-slate-300"}>
                {m.failed_tests}
              </span>
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              {m.last_run_total_tests > 0
                ? `Last run: ${m.last_run_total_tests} executed (${m.skipped_tests} skipped)`
                : "No assessment run yet — click Run above"}
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Open / Critical Vulnerabilities</span>
              <AlertTriangle className="h-4 w-4 text-amber-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono text-2xl font-semibold tabular-nums">
              <span className={m.open_vulnerabilities > 0 ? "text-amber-300" : "text-white"}>
                {m.open_vulnerabilities}
              </span>
              <span className="text-xs font-normal text-slate-500">open</span>
              <span className="text-rose-400 text-base">({m.critical_vulnerabilities} crit)</span>
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              {m.security_events_total} recorded security audit events
            </div>
          </Card>
        </div>
      )}

      {/* Charts Row */}
      {data && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Vulnerability Severity Distribution
              </h2>
              <Link to="/vulnerabilities" className="text-xs text-sky-400 hover:underline">
                View All
              </Link>
            </div>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.severity_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#1e293b",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" name="Total Findings" radius={[4, 4, 0, 0]}>
                    {data.severity_distribution.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_COLORS[entry.severity] || "#38bdf8"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Security Test Results by Category
              </h2>
              <Link to="/tests" className="text-xs text-sky-400 hover:underline">
                Open Test Runner
              </Link>
            </div>
            {data.test_results_by_category.length === 0 ? (
              <div className="flex h-56 flex-col items-center justify-center gap-2 text-center text-xs text-slate-400">
                <p>No automated security test run recorded yet.</p>
                {canRunTests && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleQuickVerificationRun()}
                    disabled={runningBaseline}
                  >
                    Execute Baseline Suite
                  </Button>
                )}
              </div>
            ) : (
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.test_results_by_category}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="category" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#1e293b",
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="passed" stackId="a" name="Passed" fill="#10b981" />
                    <Bar dataKey="failed" stackId="a" name="Failed" fill="#f43f5e" />
                    <Bar dataKey="skipped" stackId="a" name="Skipped" fill="#475569" />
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
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Recent Findings
              </h2>
              <Link to="/vulnerabilities" className="text-xs text-sky-400 hover:underline">
                Manage
              </Link>
            </div>
            {data.recent_findings.length === 0 ? (
              <p className="py-8 text-center text-xs text-slate-500">
                No vulnerability findings opened. Controls are passing or enable training fixtures
                in Settings to test detection.
              </p>
            ) : (
              <div className="space-y-2.5">
                {data.recent_findings.map((f) => (
                  <Link
                    key={f.id}
                    to={`/vulnerabilities/${f.id}`}
                    className="block rounded border border-slate-800/80 bg-[#090c12] p-2.5 transition-colors hover:border-slate-700"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-sky-300">
                        {f.finding_code}
                      </span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <div className="mt-1 truncate text-xs text-slate-200">{f.title}</div>
                    <div className="mt-1.5 flex items-center justify-between">
                      <span className="truncate font-mono text-[10px] text-slate-400">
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
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Activity className="h-3.5 w-3.5 text-sky-400" />
                Recent Security Events
              </h2>
              <Link to="/events" className="text-xs text-sky-400 hover:underline">
                Event Log
              </Link>
            </div>
            <div className="space-y-2">
              {data.recent_events.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded border border-slate-800/80 bg-[#090c12] p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-medium text-slate-200">
                      {ev.event_type}
                    </span>
                    <SeverityBadge severity={ev.severity} />
                  </div>
                  <p className="mt-1 line-clamp-2 text-[11px] text-slate-400">{ev.description}</p>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-500">
                    <span className="flex items-center gap-1.5">
                      <MethodBadge method={ev.http_method} />
                      <span className="font-mono truncate max-w-[130px]">{ev.endpoint}</span>
                    </span>
                    <span>{formatTimestamp(ev.created_at)}</span>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          {/* Remediation Verification Activity */}
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                Remediation Activity
              </h2>
              <Link to="/remediation" className="text-xs text-sky-400 hover:underline">
                Workflow
              </Link>
            </div>
            {data.remediation_activity.length === 0 ? (
              <p className="py-8 text-center text-xs text-slate-500">
                No remediation verification retests executed yet.
              </p>
            ) : (
              <div className="space-y-2">
                {data.remediation_activity.map((act) => (
                  <div
                    key={act.id}
                    className="rounded border border-slate-800/80 bg-[#090c12] p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[10px] font-semibold text-sky-300">
                        {act.verification_type}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {act.previous_status} → {act.new_status}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-300">{act.evidence_summary}</p>
                    <div className="mt-1 text-[10px] text-slate-500">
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
