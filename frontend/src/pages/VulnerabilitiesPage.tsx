import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus, RefreshCw, Search } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import type { VulnerabilityFinding } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  Button,
  Card,
  Input,
  MethodBadge,
  Select,
  SeverityBadge,
  StatusBadge,
} from "../components/ui/primitives";

export function VulnerabilitiesPage() {
  const { user } = useAuth();
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [endpointFilter, setEndpointFilter] = useState("");
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Manual finding creation form
  const [newTitle, setNewTitle] = useState("");
  const [newCategory, setNewCategory] = useState("Authorization");
  const [newEndpoint, setNewEndpoint] = useState("/api/v1/patients/{patient_id}");
  const [newMethod, setNewMethod] = useState("GET");
  const [newSeverity, setNewSeverity] = useState("High");
  const [newCvssVector, setNewCvssVector] = useState(
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  );
  const [newCwe, setNewCwe] = useState("CWE-639");
  const [newOwasp, setNewOwasp] = useState("API1:2023 Broken Object Level Authorization");
  const [newDesc, setNewDesc] = useState("");
  const [newEvidence, setNewEvidence] = useState("");
  const [newRepro, setNewRepro] = useState("");
  const [newImpact, setNewImpact] = useState("");
  const [newRemediation, setNewRemediation] = useState("");

  const canCreate = user?.role === "Administrator" || user?.role === "Security Analyst";

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (severityFilter) params.set("severity", severityFilter);
      if (categoryFilter) params.set("category", categoryFilter);
      if (statusFilter) params.set("status", statusFilter);
      if (endpointFilter.trim()) params.set("endpoint", endpointFilter.trim());
      const qs = params.toString();
      const resp = await apiRequest<VulnerabilityFinding[]>(
        `/vulnerabilities${qs ? `?${qs}` : ""}`,
      );
      setFindings(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings.");
    } finally {
      setLoading(false);
    }
  }, [severityFilter, categoryFilter, statusFilter, endpointFilter]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest("/vulnerabilities", {
        method: "POST",
        body: JSON.stringify({
          title: newTitle,
          description: newDesc,
          category: newCategory,
          affected_endpoint: newEndpoint,
          http_method: newMethod,
          severity: newSeverity,
          cvss_vector: newCvssVector || null,
          cwe_id: newCwe || null,
          owasp_category: newOwasp,
          technical_evidence: newEvidence,
          reproduction_steps: newRepro,
          business_impact: newImpact,
          remediation_recommendation: newRemediation,
        }),
      });
      setShowCreateModal(false);
      setNewTitle("");
      setNewDesc("");
      setNewEvidence("");
      setNewRepro("");
      setNewImpact("");
      setNewRemediation("");
      await loadFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create finding.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">
            Vulnerability Management
          </h1>
          <p className="text-xs text-slate-400">
            Track, triage, assign, and technically verify API vulnerability findings with official
            CVSS v3.1 scoring.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={() => void loadFindings()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          {canCreate && (
            <Button onClick={() => setShowCreateModal(!showCreateModal)}>
              <Plus className="h-3.5 w-3.5" />
              Log Manual Finding
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {showCreateModal && (
        <Card className="p-5">
          <h2 className="mb-3 text-sm font-semibold text-white">
            Document Manual Security Assessment Finding
          </h2>
          <form
            onSubmit={(e) => void handleCreateFinding(e)}
            className="grid grid-cols-1 gap-3 md:grid-cols-2"
          >
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">Finding Title</label>
              <Input
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="Missing Object-Level Ownership Validation on Legacy Export"
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Severity</label>
              <Select
                className="w-full"
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value)}
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Category</label>
              <Select
                className="w-full"
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value)}
              >
                <option value="Authentication">Authentication</option>
                <option value="Authorization">Authorization</option>
                <option value="Input Validation">Input Validation</option>
                <option value="API Configuration">API Configuration</option>
                <option value="Business Logic">Business Logic</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">
                HTTP Method &amp; Endpoint
              </label>
              <div className="flex gap-2">
                <Select value={newMethod} onChange={(e) => setNewMethod(e.target.value)}>
                  <option value="GET">GET</option>
                  <option value="POST">POST</option>
                  <option value="PATCH">PATCH</option>
                  <option value="PUT">PUT</option>
                  <option value="DELETE">DELETE</option>
                </Select>
                <Input
                  value={newEndpoint}
                  onChange={(e) => setNewEndpoint(e.target.value)}
                  required
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">
                CVSS v3.1 Base Vector (Calculated per FIRST.org spec)
              </label>
              <Input
                value={newCvssVector}
                onChange={(e) => setNewCvssVector(e.target.value)}
                placeholder="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">OWASP API Top 10 Category</label>
              <Input value={newOwasp} onChange={(e) => setNewOwasp(e.target.value)} required />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">CWE Reference</label>
              <Input value={newCwe} onChange={(e) => setNewCwe(e.target.value)} />
            </div>
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">Technical Description</label>
              <Input
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Detailed root-cause explanation..."
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Sanitized Evidence</label>
              <Input
                value={newEvidence}
                onChange={(e) => setNewEvidence(e.target.value)}
                placeholder="HTTP 200 returned for foreign resource UUID..."
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Reproduction Steps</label>
              <Input
                value={newRepro}
                onChange={(e) => setNewRepro(e.target.value)}
                placeholder="1. Authenticate as User B... 2. Request Resource A..."
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Business Impact</label>
              <Input
                value={newImpact}
                onChange={(e) => setNewImpact(e.target.value)}
                placeholder="Cross-tenant record disclosure..."
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">
                Remediation Recommendation
              </label>
              <Input
                value={newRemediation}
                onChange={(e) => setNewRemediation(e.target.value)}
                placeholder="Enforce object ownership predicate on query..."
                required
              />
            </div>
            <div className="flex justify-end gap-2 md:col-span-2">
              <Button type="button" variant="secondary" onClick={() => setShowCreateModal(false)}>
                Cancel
              </Button>
              <Button type="submit">Save Manual Finding</Button>
            </div>
          </form>
        </Card>
      )}

      {/* Filter Controls */}
      <Card className="p-3.5">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-500" />
            <Input
              aria-label="Filter by endpoint"
              className="pl-8"
              placeholder="Filter by endpoint path..."
              value={endpointFilter}
              onChange={(e) => setEndpointFilter(e.target.value)}
            />
          </div>

          <Select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </Select>

          <Select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="">All Categories</option>
            <option value="Authentication">Authentication</option>
            <option value="Authorization">Authorization</option>
            <option value="Input Validation">Input Validation</option>
            <option value="API Configuration">API Configuration</option>
            <option value="Business Logic">Business Logic</option>
          </Select>

          <Select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="Open">Open</option>
            <option value="In Progress">In Progress</option>
            <option value="Fixed">Fixed (Pending Retest)</option>
            <option value="Verified">Verified (Retested)</option>
            <option value="Reopened">Reopened</option>
            <option value="Accepted Risk">Accepted Risk</option>
          </Select>
        </div>
      </Card>

      {/* Findings Table */}
      <Card className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">ID</th>
              <th className="px-4 py-3">Title &amp; Provenance</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Category</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Discovered</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                  Loading vulnerability findings...
                </td>
              </tr>
            ) : findings.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                  No findings match the current filter. Enable the local BOLA training fixture in{" "}
                  <Link to="/settings" className="text-sky-400 underline">
                    Settings
                  </Link>{" "}
                  and run the authorization test suite to observe live finding generation &amp;
                  remediation verification.
                </td>
              </tr>
            ) : (
              findings.map((f) => (
                <tr key={f.id} className="hover:bg-slate-900/50 transition-colors">
                  <td className="px-4 py-3 font-mono font-semibold text-sky-300">
                    <Link to={`/vulnerabilities/${f.id}`} className="hover:underline">
                      {f.finding_code}
                    </Link>
                  </td>
                  <td className="px-4 py-3">
                    <Link
                      to={`/vulnerabilities/${f.id}`}
                      className="font-medium text-slate-100 hover:text-sky-300"
                    >
                      {f.title}
                    </Link>
                    <div className="mt-0.5 flex items-center gap-2 text-[10px] text-slate-500">
                      <span>
                        {f.is_automated_finding
                          ? `Automated Test (${f.source_test_id})`
                          : "Manual Assessment Entry"}
                      </span>
                      {f.cvss_score !== null && (
                        <span className="font-mono text-slate-400">
                          • CVSS {f.cvss_score.toFixed(1)}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="px-4 py-3 text-slate-300">{f.category}</td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-1.5">
                      <MethodBadge method={f.http_method} />
                      <span className="font-mono text-[11px] text-slate-300">
                        {f.affected_endpoint}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={f.status} verified={f.is_technically_verified} />
                  </td>
                  <td className="px-4 py-3 text-[11px] text-slate-400">
                    {formatTimestamp(f.discovered_at)}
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
