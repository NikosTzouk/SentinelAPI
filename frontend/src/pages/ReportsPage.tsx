import React, { useCallback, useEffect, useState } from "react";
import { Download, FileSpreadsheet, FileText } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest, downloadPdfReport } from "../services/api";
import type { ReportHistoryItem } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  AlertBanner,
  Button,
  Card,
  EmptyState,
  Input,
  PageHeader,
  TableShell,
} from "../components/ui/primitives";

export function ReportsPage() {
  const { user } = useAuth();
  const [title, setTitle] = useState("SentinelAPI Security Posture & Verification Report");
  const [includeInfo, setIncludeInfo] = useState(true);
  const [history, setHistory] = useState<ReportHistoryItem[]>([]);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const canGenerate = user?.role === "Administrator" || user?.role === "Security Analyst";

  const loadHistory = useCallback(async () => {
    try {
      const rows = await apiRequest<ReportHistoryItem[]>("/reports/history");
      setHistory(rows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load report history.");
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    setNotice(null);
    try {
      const { blob, filename } = await downloadPdfReport(title, includeInfo);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setNotice(`Generated and downloaded ${filename} (${Math.round(blob.size / 1024)} KB).`);
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "PDF generation failed.");
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Assessment Reporting Engine"
        description="Generate executive and engineering PDF reports with posture scoring, CVSS v3.1 findings, sanitized evidence, and verification logs."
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

      {canGenerate ? (
        <Card className="p-5">
          <form onSubmit={(e) => void handleGenerate(e)} className="space-y-4">
            <div className="flex items-center gap-2 text-xs font-semibold tracking-tight text-[#F1F3F7]">
              <FileText className="h-4 w-4 text-[#8CA6FF]" />
              Configure PDF Security Report
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1.5 block text-xs text-[#929AAA]" htmlFor="report-title">
                  Report Title
                </label>
                <Input
                  id="report-title"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                />
              </div>
              <div className="flex items-end">
                <label className="flex h-[34px] w-full cursor-pointer items-center gap-2 rounded-lg border border-white/[0.08] bg-[#090B10]/70 px-3 text-xs text-[#D6DBE5] transition-colors hover:border-white/[0.14]">
                  <input
                    type="checkbox"
                    checked={includeInfo}
                    onChange={(e) => setIncludeInfo(e.target.checked)}
                    className="h-3.5 w-3.5 rounded accent-[#6C8CFF]"
                  />
                  Include Informational Findings
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] pt-4 text-xs text-[#929AAA]">
              <span>
                Includes Executive Summary, Scope, OWASP Methodology, Score, Distribution, Technical
                Evidence, and Verification Audit Trail.
              </span>
              <Button type="submit" disabled={generating}>
                <Download className="h-3.5 w-3.5" />
                {generating ? "Rendering Vector PDF..." : "Generate & Download PDF"}
              </Button>
            </div>
          </form>
        </Card>
      ) : (
        <Card className="p-4 text-xs text-[#929AAA]">
          PDF report generation requires Administrator or Security Analyst privileges. Previously
          generated report metadata is listed below.
        </Card>
      )}

      {/* Report History */}
      <TableShell>
        <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-3.5">
          <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
            Generated Assessment Reports
          </h2>
          <span className="font-mono text-[10px] text-[#626D7E]">{history.length} archived</span>
        </div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.07] bg-[#090B10]/60 text-[10px] font-medium uppercase tracking-[0.07em] text-[#626D7E]">
            <tr>
              <th className="px-4 py-3">Generated At</th>
              <th className="px-4 py-3">Report Title</th>
              <th className="px-4 py-3">Target Scope</th>
              <th className="px-4 py-3">Posture Score</th>
              <th className="px-4 py-3">Findings (Crit / High)</th>
              <th className="px-4 py-3">Data Provenance</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.055]">
            {history.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  <EmptyState
                    icon={<FileSpreadsheet className="h-4 w-4" />}
                    title="No PDF reports generated yet"
                    description="Configure a report title above and click Generate & Download PDF to create your first executive report."
                  />
                </td>
              </tr>
            ) : (
              history.map((r) => (
                <tr key={r.id} className="transition-colors hover:bg-white/[0.025]">
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#626D7E]">
                    {formatTimestamp(r.created_at)}
                  </td>
                  <td className="px-4 py-3 font-medium text-[#F1F3F7]">{r.title}</td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#D6DBE5]">
                    {r.scope_target}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-[#8CA6FF]">
                    {r.overall_score} / 100
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[#D6DBE5]">
                    {r.total_findings} ({r.critical_count} C / {r.high_count} H)
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className="rounded-md border border-white/[0.08] bg-white/[0.04] px-2 py-0.5 text-[10px] text-[#D6DBE5]">
                      {r.includes_non_automated_findings
                        ? "Automated + Manual"
                        : "100% Automated HTTP Tests"}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </TableShell>
    </div>
  );
}
