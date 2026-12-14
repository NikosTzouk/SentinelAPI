import { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Play, Shield, Terminal } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { TestCaseDescriptor, TestRunResponse } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  Button,
  Card,
  MethodBadge,
  SeverityBadge,
  TestStatusBadge,
} from "../components/ui/primitives";

const CATEGORIES = [
  "ALL",
  "Authentication",
  "Authorization",
  "Input Validation",
  "API Configuration",
  "Business Logic",
];

export function SecurityTestsPage() {
  const { user } = useAuth();
  const [registry, setRegistry] = useState<TestCaseDescriptor[]>([]);
  const [runs, setRuns] = useState<TestRunResponse[]>([]);
  const [zapStatus, setZapStatus] = useState<{
    connected: boolean;
    zap_url: string;
    version?: string;
    note?: string;
  } | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<string>("ALL");
  const [includeTraining, setIncludeTraining] = useState<boolean>(true);
  const [expandedTestId, setExpandedTestId] = useState<string | null>(null);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const canRun = user?.role === "Administrator" || user?.role === "Security Analyst";

  const loadData = useCallback(async () => {
    try {
      const [regResp, runsResp, zapResp] = await Promise.all([
        apiRequest<TestCaseDescriptor[]>("/security/tests/registry"),
        apiRequest<TestRunResponse[]>("/security/tests/runs?limit=8"),
        apiRequest<{ connected: boolean; zap_url: string; version?: string; note?: string }>(
          "/security/zap/status",
        ),
      ]);
      setRegistry(regResp);
      setRuns(runsResp);
      setZapStatus(zapResp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load test suites.");
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const executeSuite = async (testIds?: string[]) => {
    setRunning(true);
    setError(null);
    try {
      const body: Record<string, unknown> = {
        include_training_fixture_tests: includeTraining,
      };
      if (testIds && testIds.length > 0) {
        body.test_ids = testIds;
      } else if (selectedCategory !== "ALL") {
        body.categories = [selectedCategory];
      }
      await apiRequest<TestRunResponse>("/security/tests/run", {
        method: "POST",
        body: JSON.stringify(body),
      });
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Test execution failed.");
    } finally {
      setRunning(false);
    }
  };

  const latestRun = runs[0] || null;
  const latestResultsMap = new Map((latestRun?.results || []).map((r) => [r.test_id, r]));

  const visibleTests = registry.filter((t) => {
    if (!includeTraining && t.targets_training_fixture) return false;
    if (selectedCategory !== "ALL" && t.category !== selectedCategory) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">
            API Security Testing Engine
          </h1>
          <p className="text-xs text-slate-400">
            Execute non-destructive, scope-validated HTTP security verifications across OWASP API
            Security Top 10 categories.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0d1119] px-3 py-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={includeTraining}
              onChange={(e) => setIncludeTraining(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900"
            />
            Include Training Fixture Probe
          </label>
          {canRun && (
            <Button onClick={() => void executeSuite()} disabled={running}>
              <Play className="h-3.5 w-3.5" />
              {running
                ? "Executing Live HTTP Probes..."
                : selectedCategory === "ALL"
                  ? "Run All Safe Tests"
                  : `Run ${selectedCategory} Suite`}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* OWASP ZAP & Latest Run Summary Bar */}
      <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-3">
        <Card className="p-3.5 lg:col-span-2">
          {latestRun ? (
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div>
                <span className="text-slate-400">Latest Execution:</span>{" "}
                <span className="font-mono text-slate-200">{latestRun.target_base_url}</span>
                <span className="ml-2 text-slate-500">
                  ({formatTimestamp(latestRun.started_at)} • {latestRun.duration_ms} ms)
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono">
                <span className="text-emerald-400">{latestRun.passed_tests} PASS</span>
                <span className="text-rose-400">{latestRun.failed_tests} FAIL</span>
                <span className="text-slate-400">{latestRun.skipped_tests} SKIP</span>
                <span className="rounded bg-sky-500/15 px-2 py-0.5 text-sky-300">
                  {latestRun.findings_generated} findings opened
                </span>
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-400">
              No test suite execution recorded yet. Select a suite and run to verify live API
              controls.
            </div>
          )}
        </Card>

        <Card className="p-3.5">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-1.5 font-medium text-slate-300">
              <Shield className="h-3.5 w-3.5 text-sky-400" />
              OWASP ZAP Bridge
            </span>
            <span
              className={`rounded px-2 py-0.5 font-mono text-[10px] ${
                zapStatus?.connected
                  ? "bg-emerald-500/15 text-emerald-300"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              {zapStatus?.connected ? `CONNECTED v${zapStatus.version}` : "OPTIONAL DAEMON OFFLINE"}
            </span>
          </div>
        </Card>
      </div>

      {/* Suite Category Filter Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3">
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setSelectedCategory(cat)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              selectedCategory === cat
                ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
            }`}
          >
            {cat === "ALL" ? `All Suites (${registry.length})` : cat}
          </button>
        ))}
      </div>

      {/* Modular Test Registry Table */}
      <Card className="overflow-hidden">
        <div className="divide-y divide-slate-800/80">
          {visibleTests.map((t) => {
            const expanded = expandedTestId === t.test_id;
            const latestRes = latestResultsMap.get(t.test_id);
            const effectiveStatus = latestRes?.status || t.last_status;

            return (
              <div key={t.test_id} className="bg-[#0d1119]">
                <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-slate-900/40">
                  <button
                    type="button"
                    onClick={() => setExpandedTestId(expanded ? null : t.test_id)}
                    className="flex flex-1 items-start gap-3 text-left min-w-[260px]"
                  >
                    {expanded ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                    )}
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-sky-300">
                          {t.test_id}
                        </span>
                        <span className="text-xs font-medium text-white">{t.title}</span>
                        {t.targets_training_fixture && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            TRAINING FIXTURE
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-400">{t.description}</p>
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <MethodBadge method={t.http_method} />
                        <span className="font-mono text-[11px] text-slate-300">
                          {t.target_endpoint}
                        </span>
                        <span className="text-[11px] text-slate-500">• {t.owasp_category}</span>
                        <span className="font-mono text-[11px] text-slate-500">({t.cwe_id})</span>
                      </div>
                    </div>
                  </button>

                  <div className="flex items-center gap-2.5">
                    <SeverityBadge severity={t.severity} />
                    <TestStatusBadge status={effectiveStatus} />
                    {canRun && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={running}
                        onClick={() => void executeSuite([t.test_id])}
                      >
                        Run Test
                      </Button>
                    )}
                  </div>
                </div>

                {expanded && (
                  <div className="border-t border-slate-800/70 bg-[#090c12] px-10 py-3.5 text-xs space-y-2.5">
                    <div>
                      <span className="font-semibold text-slate-300">Test Methodology: </span>
                      <span className="text-slate-400">{t.methodology}</span>
                    </div>
                    <div>
                      <span className="font-semibold text-slate-300">Remediation Guidance: </span>
                      <span className="text-slate-400">{t.remediation_guidance}</span>
                    </div>
                    {latestRes && (
                      <div className="space-y-1">
                        <div className="flex items-center gap-1.5 font-semibold text-slate-300">
                          <Terminal className="h-3.5 w-3.5 text-sky-400" />
                          Latest Sanitized HTTP Execution Evidence ({latestRes.duration_ms} ms)
                        </div>
                        <pre className="overflow-x-auto rounded border border-slate-800 bg-[#06080d] p-3 font-mono text-[11px] text-slate-300">
                          {JSON.stringify(latestRes.evidence, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Card>
    </div>
  );
}
