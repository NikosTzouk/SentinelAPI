import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, Play, RefreshCw } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { RemediationTaskItem, VerificationHistoryItem } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import { Button, Card, Select, SeverityBadge, StatusBadge } from "../components/ui/primitives";

export function RemediationPage() {
  const { user } = useAuth();
  const [tasks, setTasks] = useState<RemediationTaskItem[]>([]);
  const [history, setHistory] = useState<VerificationHistoryItem[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const canRetest = user?.role === "Administrator" || user?.role === "Security Analyst";
  const canUpdateTask =
    user?.role === "Administrator" ||
    user?.role === "Security Analyst" ||
    user?.role === "Developer";

  const loadRemediation = useCallback(async () => {
    try {
      const resp = await apiRequest<{
        tasks: RemediationTaskItem[];
        verification_history: VerificationHistoryItem[];
      }>("/remediation/overview");
      setTasks(resp.tasks);
      setHistory(resp.verification_history);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load remediation queue.");
    }
  }, []);

  useEffect(() => {
    void loadRemediation();
  }, [loadRemediation]);

  const handleTaskStatusChange = async (taskId: string, newStatus: string) => {
    setBusyId(taskId);
    setError(null);
    try {
      await apiRequest(`/remediation/tasks/${taskId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: newStatus }),
      });
      await loadRemediation();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update task.");
    } finally {
      setBusyId(null);
    }
  };

  const handleRetestFinding = async (findingId: string, findingCode?: string) => {
    setBusyId(findingId);
    setError(null);
    setNotice(null);
    try {
      const resp = await apiRequest<{
        verification_log: { new_status: string; evidence_summary: string };
      }>(`/vulnerabilities/${findingId}/retest`, {
        method: "POST",
        body: JSON.stringify({ notes: "Triggered from Remediation Verification console" }),
      });
      setNotice(
        `${findingCode || "Finding"} retested → ${resp.verification_log.new_status}: ${resp.verification_log.evidence_summary}`,
      );
      await loadRemediation();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Automated retest failed.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">
            Remediation &amp; Technical Verification
          </h1>
          <p className="text-xs text-slate-400">
            Closed-loop engineering workflow: developer fix → automated security retest →
            cryptographically logged verification.
          </p>
        </div>
        <Button variant="secondary" onClick={() => void loadRemediation()}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {/* Active Remediation Tasks */}
      <Card className="p-4">
        <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Remediation Engineering Tasks ({tasks.length})
        </h2>
        {tasks.length === 0 ? (
          <p className="py-8 text-center text-xs text-slate-500">
            No remediation tasks queued. Failed automated security tests automatically generate
            tracked tasks here.
          </p>
        ) : (
          <div className="space-y-2.5">
            {tasks.map((t) => (
              <div
                key={t.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 bg-[#090c12] p-3.5 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={`/vulnerabilities/${t.finding_id}`}
                      className="font-mono font-semibold text-sky-300 hover:underline"
                    >
                      {t.finding_code}
                    </Link>
                    {t.finding_severity && <SeverityBadge severity={t.finding_severity} />}
                    {t.finding_status && (
                      <StatusBadge status={t.finding_status} verified={t.is_technically_verified} />
                    )}
                  </div>
                  <div className="font-medium text-slate-100">{t.title}</div>
                  <div className="text-[11px] text-slate-400">{t.notes}</div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {canUpdateTask && (
                    <Select
                      value={t.status}
                      disabled={busyId === t.id}
                      onChange={(e) => void handleTaskStatusChange(t.id, e.target.value)}
                    >
                      <option value="Pending">Pending</option>
                      <option value="In Progress">In Progress</option>
                      <option value="Ready for Retest">Ready for Retest</option>
                      {canRetest && <option value="Verified">Verified</option>}
                      {canRetest && <option value="Failed Retest">Failed Retest</option>}
                    </Select>
                  )}

                  {canRetest && t.source_test_id && (
                    <Button
                      size="sm"
                      disabled={busyId === t.finding_id}
                      onClick={() => void handleRetestFinding(t.finding_id, t.finding_code)}
                    >
                      <Play className="h-3 w-3" />
                      {busyId === t.finding_id ? "Retesting..." : `Verify (${t.source_test_id})`}
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Verification History Distinguishing Manual vs Automated Retest */}
      <Card className="p-4">
        <div className="mb-3 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Immutable Verification History
          </h2>
        </div>
        {history.length === 0 ? (
          <p className="py-8 text-center text-xs text-slate-500">
            No verification events recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Finding</th>
                  <th className="px-3 py-2.5">Verification Method</th>
                  <th className="px-3 py-2.5">Transition</th>
                  <th className="px-3 py-2.5">Evidence Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((item) => (
                  <tr key={item.id}>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(item.verified_at)}
                    </td>
                    <td className="px-3 py-2.5 font-mono font-semibold text-sky-300">
                      <Link to={`/vulnerabilities/${item.finding_id}`} className="hover:underline">
                        {item.finding_code}
                      </Link>
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          item.verification_type === "AUTOMATED_RETEST"
                            ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {item.verification_type}
                        {item.test_id_executed ? ` (${item.test_id_executed})` : ""}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-200">
                      {item.previous_status} → {item.new_status}
                    </td>
                    <td className="px-3 py-2.5 text-slate-300">{item.evidence_summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
