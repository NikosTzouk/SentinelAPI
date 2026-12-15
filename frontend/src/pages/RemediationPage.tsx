import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, Play, RefreshCw } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { RemediationTaskItem, VerificationHistoryItem } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  AlertBanner,
  Button,
  Card,
  EmptyState,
  PageHeader,
  Select,
  SeverityBadge,
  StatusBadge,
  TableShell,
} from "../components/ui/primitives";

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
      <PageHeader
        title="Remediation & Technical Verification"
        description="Closed-loop engineering workflow: developer fix → automated security retest → cryptographically logged verification."
        actions={
          <Button variant="secondary" onClick={() => void loadRemediation()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        }
      />

      {error && (
        <AlertBanner variant="error" onDismiss={() => setError(null)}>
          {error}
        </AlertBanner>
      )}
      {notice && (
        <AlertBanner variant="success" onDismiss={() => setNotice(null)}>
          {notice}
        </AlertBanner>
      )}

      {/* Active Remediation Tasks */}
      <Card className="p-5">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
            Remediation Engineering Tasks
          </h2>
          <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 font-mono text-[10px] text-[#929AAA]">
            {tasks.length} queued
          </span>
        </div>
        {tasks.length === 0 ? (
          <EmptyState
            icon={<CheckCircle2 className="h-4 w-4" />}
            title="No remediation tasks queued"
            description="Failed automated security tests automatically generate tracked remediation tasks here."
          />
        ) : (
          <div className="space-y-2.5">
            {tasks.map((t) => (
              <div
                key={t.id}
                className="surface-inset flex flex-wrap items-center justify-between gap-3 rounded-xl p-4 text-xs transition-colors hover:border-white/[0.12]"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={`/vulnerabilities/${t.finding_id}`}
                      className="font-mono font-semibold text-[#8CA6FF] hover:underline"
                    >
                      {t.finding_code}
                    </Link>
                    {t.finding_severity && <SeverityBadge severity={t.finding_severity} />}
                    {t.finding_status && (
                      <StatusBadge status={t.finding_status} verified={t.is_technically_verified} />
                    )}
                  </div>
                  <div className="font-medium text-[#F1F3F7]">{t.title}</div>
                  {t.notes && <div className="text-[11px] text-[#929AAA]">{t.notes}</div>}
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

      {/* Immutable Verification History Table */}
      <TableShell>
        <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-[#46C893]" />
            <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
              Immutable Verification History
            </h2>
          </div>
          <span className="font-mono text-[10px] text-[#626D7E]">{history.length} records</span>
        </div>
        {history.length === 0 ? (
          <EmptyState
            title="No verification events recorded yet"
            description="Automated retests and status transitions will appear in this audit log."
          />
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.07] bg-[#090B10]/60 text-[10px] font-medium uppercase tracking-[0.07em] text-[#626D7E]">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Finding</th>
                <th className="px-4 py-3">Verification Method</th>
                <th className="px-4 py-3">Transition</th>
                <th className="px-4 py-3">Evidence Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.055]">
              {history.map((item) => (
                <tr key={item.id} className="transition-colors hover:bg-white/[0.025]">
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#626D7E]">
                    {formatTimestamp(item.verified_at)}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-[#8CA6FF]">
                    <Link to={`/vulnerabilities/${item.finding_id}`} className="hover:underline">
                      {item.finding_code}
                    </Link>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        item.verification_type === "AUTOMATED_RETEST"
                          ? "border-[#46C893]/25 bg-[#46C893]/[0.12] text-[#7BE0B5]"
                          : "border-white/[0.08] bg-white/[0.04] text-[#929AAA]"
                      }`}
                    >
                      {item.verification_type}
                      {item.test_id_executed ? ` (${item.test_id_executed})` : ""}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#F1F3F7]">
                    {item.previous_status} → {item.new_status}
                  </td>
                  <td className="px-4 py-3 text-[#D6DBE5]">{item.evidence_summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </TableShell>
    </div>
  );
}
