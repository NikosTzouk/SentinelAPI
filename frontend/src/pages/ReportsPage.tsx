import React, { useCallback, useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest, downloadPdfReport } from "../services/api";
import type { ReportHistoryItem } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import { Button, Card, Input } from "../components/ui/primitives";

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
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-white">
          Security Assessment Reporting Engine
        </h1>
        <p className="text-xs text-slate-400">
          Generate executive and engineering PDF reports with posture scoring, CVSS v3.1 findings,
          sanitized evidence, and verification logs.
        </p>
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

      {canGenerate ? (
        <Card className="p-5">
          <form onSubmit={(e) => void handleGenerate(e)} className="space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <FileText className="h-4 w-4 text-sky-400" />
              Configure PDF Security Report
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs text-slate-300" htmlFor="report-title">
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
                <label className="flex h-8 w-full items-center gap-2 rounded-md border border-slate-800 bg-[#090c12] px-3 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={includeInfo}
                    onChange={(e) => setIncludeInfo(e.target.checked)}
                  />
                  Include Informational Findings
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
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
        <Card className="p-4 text-xs text-slate-400">
          PDF report generation requires Administrator or Security Analyst privileges. Previously
          generated report metadata is listed below.
        </Card>
      )}

      {/* Report History */}
      <Card className="overflow-x-auto">
        <div className="border-b border-slate-800 px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Generated Assessment Reports ({history.length})
        </div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Generated At</th>
              <th className="px-4 py-2.5">Report Title</th>
              <th className="px-4 py-2.5">Target Scope</th>
              <th className="px-4 py-2.5">Posture Score</th>
              <th className="px-4 py-2.5">Findings (Crit / High)</th>
              <th className="px-4 py-2.5">Data Provenance</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {history.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No PDF reports generated yet.
                </td>
              </tr>
            ) : (
              history.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(r.created_at)}
                  </td>
                  <td className="px-4 py-2.5 font-medium text-slate-100">{r.title}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                    {r.scope_target}
                  </td>
                  <td className="px-4 py-2.5 font-mono font-semibold text-sky-300">
                    {r.overall_score} / 100
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {r.total_findings} ({r.critical_count} C / {r.high_count} H)
                  </td>
                  <td className="px-4 py-2.5">
                    <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300">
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
      </Card>
    </div>
  );
}
