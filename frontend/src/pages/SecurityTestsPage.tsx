import { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, FlaskConical, Play, Shield, Terminal } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { TestCaseDescriptor, TestRunResponse } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  AlertBanner,
  Button,
  Card,
  EmptyState,
  MethodBadge,
  PageHeader,
  SeverityBadge,
  TableShell,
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
      <PageHeader
        title="API Security Testing Engine"
        description="Execute non-destructive, scope-validated HTTP security verifications across OWASP API Security Top 10 categories."
        actions={
          <>
            <label className="flex h-8 cursor-pointer items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.03] px-3 text-xs text-[#D6DBE5] transition-colors hover:border-white/[0.14]">
              <input
                type="checkbox"
                checked={includeTraining}
                onChange={(e) => setIncludeTraining(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-white/20 bg-[#090B10] accent-[#6C8CFF]"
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
          </>
        }
      />

      {error && (
        <AlertBanner variant="error" onDismiss={() => setError(null)}>
          {error}
        </AlertBanner>
      )}

      {/* OWASP ZAP & Latest Run Summary Bar */}
      <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-3">
        <Card className="p-4 lg:col-span-2">
          {latestRun ? (
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="min-w-0">
                <span className="text-[#626D7E]">Latest Execution:</span>{" "}
                <span className="font-mono text-[#F1F3F7]">{latestRun.target_base_url}</span>
                <span className="ml-2 font-mono text-[11px] text-[#626D7E]">
                  {formatTimestamp(latestRun.started_at)} • {latestRun.duration_ms} ms
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                <span className="text-[#46C893]">{latestRun.passed_tests} PASS</span>
                <span className="text-[#E56472]">{latestRun.failed_tests} FAIL</span>
                <span className="text-[#929AAA]">{latestRun.skipped_tests} SKIP</span>
                <span className="rounded-md border border-[#6C8CFF]/25 bg-[#6C8CFF]/[0.1] px-2 py-0.5 text-[#9AB4FF]">
                  {latestRun.findings_generated} findings opened
                </span>
              </div>
            </div>
          ) : (
            <div className="text-xs text-[#929AAA]">
              No test suite execution recorded yet. Select a suite and run to verify live API
              controls.
            </div>
          )}
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-2 font-medium text-[#F1F3F7]">
              <Shield className="h-3.5 w-3.5 text-[#8CA6FF]" />
              OWASP ZAP Bridge
            </span>
            <span
              className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${
                zapStatus?.connected
                  ? "border-[#46C893]/25 bg-[#46C893]/[0.12] text-[#7BE0B5]"
                  : "border-white/[0.08] bg-white/[0.04] text-[#929AAA]"
              }`}
            >
              {zapStatus?.connected ? `CONNECTED v${zapStatus.version}` : "OPTIONAL DAEMON OFFLINE"}
            </span>
          </div>
        </Card>
      </div>

      {/* Suite Category Filter Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-white/[0.07] pb-3">
        {CATEGORIES.map((cat) => {
          const active = selectedCategory === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => setSelectedCategory(cat)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-all ${
                active
                  ? "border border-[#6C8CFF]/30 bg-[#6C8CFF]/[0.12] text-[#F1F3F7]"
                  : "border border-transparent text-[#929AAA] hover:bg-white/[0.04] hover:text-[#F1F3F7]"
              }`}
            >
              {cat === "ALL" ? `All Suites (${registry.length})` : cat}
            </button>
          );
        })}
      </div>

      {/* Modular Test Registry Table */}
      <TableShell>
        {visibleTests.length === 0 ? (
          <EmptyState
            icon={<FlaskConical className="h-4 w-4" />}
            title="No security tests in this filter"
            description="Adjust the category filter or include training fixture probes to view additional tests."
          />
        ) : (
          <div className="divide-y divide-white/[0.06]">
            {visibleTests.map((t) => {
              const expanded = expandedTestId === t.test_id;
              const latestRes = latestResultsMap.get(t.test_id);
              const effectiveStatus = latestRes?.status || t.last_status;

              return (
                <div key={t.test_id}>
                  <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5 transition-colors hover:bg-white/[0.025]">
                    <button
                      type="button"
                      onClick={() => setExpandedTestId(expanded ? null : t.test_id)}
                      className="flex min-w-[260px] flex-1 items-start gap-3 text-left"
                    >
                      {expanded ? (
                        <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-[#929AAA]" />
                      ) : (
                        <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-[#626D7E]" />
                      )}
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-[#8CA6FF]">
                            {t.test_id}
                          </span>
                          <span className="text-xs font-medium text-[#F1F3F7]">{t.title}</span>
                          {t.targets_training_fixture && (
                            <span className="rounded border border-[#E5AD55]/25 bg-[#E5AD55]/[0.1] px-1.5 py-0.5 font-mono text-[10px] text-[#F1C980]">
                              TRAINING FIXTURE
                            </span>
                          )}
                        </div>
                        <p className="text-xs leading-relaxed text-[#929AAA]">{t.description}</p>
                        <div className="flex flex-wrap items-center gap-2 pt-0.5">
                          <MethodBadge method={t.http_method} />
                          <span className="font-mono text-[11px] text-[#D6DBE5]">
                            {t.target_endpoint}
                          </span>
                          <span className="text-[11px] text-[#626D7E]">• {t.owasp_category}</span>
                          <span className="font-mono text-[11px] text-[#626D7E]">({t.cwe_id})</span>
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
                    <div className="space-y-3 border-t border-white/[0.06] bg-[#090B10]/65 px-11 py-4 text-xs">
                      <div>
                        <span className="font-medium text-[#F1F3F7]">Test Methodology: </span>
                        <span className="text-[#929AAA]">{t.methodology}</span>
                      </div>
                      <div>
                        <span className="font-medium text-[#F1F3F7]">Remediation Guidance: </span>
                        <span className="text-[#929AAA]">{t.remediation_guidance}</span>
                      </div>
                      {latestRes && (
                        <div className="space-y-1.5 pt-1">
                          <div className="flex items-center gap-1.5 font-medium text-[#F1F3F7]">
                            <Terminal className="h-3.5 w-3.5 text-[#8CA6FF]" />
                            Latest Sanitized HTTP Execution Evidence ({latestRes.duration_ms} ms)
                          </div>
                          <pre className="surface-inset overflow-x-auto rounded-lg p-3 font-mono text-[11px] leading-relaxed text-[#D6DBE5]">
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
        )}
      </TableShell>
    </div>
  );
}
