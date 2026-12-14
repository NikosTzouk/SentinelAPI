import React, { useCallback, useEffect, useState } from "react";
import { Lock, Search, Unlock } from "lucide-react";
import { apiRequest } from "../services/api";
import type { EndpointCatalogItem, PatientRecord } from "../types/api";
import { Button, Card, Input, MethodBadge, Select } from "../components/ui/primitives";

export function EndpointsPage() {
  const [endpoints, setEndpoints] = useState<EndpointCatalogItem[]>([]);
  const [patients, setPatients] = useState<PatientRecord[]>([]);
  const [methodFilter, setMethodFilter] = useState("");
  const [searchFilter, setSearchFilter] = useState("");
  const [patientSearch, setPatientSearch] = useState("");
  const [probePatientId, setProbePatientId] = useState("");
  const [probeOutput, setProbeOutput] = useState<string | null>(null);

  const loadCatalog = useCallback(async () => {
    const [catResp, patResp] = await Promise.all([
      apiRequest<EndpointCatalogItem[]>("/endpoints/catalog"),
      apiRequest<PatientRecord[]>("/patients"),
    ]);
    setEndpoints(catResp);
    setPatients(patResp);
  }, []);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  const handlePatientSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const qs = patientSearch.trim() ? `?search=${encodeURIComponent(patientSearch.trim())}` : "";
    const rows = await apiRequest<PatientRecord[]>(`/patients${qs}`);
    setPatients(rows);
  };

  const handleBolaProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probePatientId.trim()) return;
    try {
      const rec = await apiRequest<PatientRecord>(
        `/patients/${encodeURIComponent(probePatientId.trim())}`,
      );
      setProbeOutput(
        `HTTP 200 OK — Authorized owner access verified for ${rec.medical_record_number} (${rec.full_name}).`,
      );
    } catch (err) {
      setProbeOutput(
        `Blocked by BOLA / Object Ownership Control: ${err instanceof Error ? err.message : "Forbidden"}`,
      );
    }
  };

  const filteredEndpoints = endpoints.filter((ep) => {
    if (methodFilter && ep.method !== methodFilter) return false;
    if (searchFilter.trim() && !ep.path.toLowerCase().includes(searchFilter.toLowerCase())) {
      return false;
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-white">
          API Endpoint Inventory &amp; DemoHealth Sandbox
        </h1>
        <p className="text-xs text-slate-400">
          Live OpenAPI route catalog inspected from FastAPI plus interactive DemoHealth synthetic
          clinical records.
        </p>
      </div>

      {/* DemoHealth Clinical Records Sandbox */}
      <Card className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">
              DemoHealth Synthetic Clinical Sandbox
            </h2>
            <p className="text-xs text-slate-400">
              Displays synthetic records visible to your RBAC identity. Test parameterized search or
              verify BOLA ownership isolation by UUID.
            </p>
          </div>
          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
            100% SYNTHETIC DATA
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <form onSubmit={(e) => void handlePatientSearch(e)} className="flex gap-2">
            <Input
              placeholder="Search synthetic patients by name or MRN..."
              value={patientSearch}
              onChange={(e) => setPatientSearch(e.target.value)}
            />
            <Button type="submit" variant="secondary">
              Query
            </Button>
          </form>

          <form onSubmit={(e) => void handleBolaProbe(e)} className="flex gap-2">
            <Input
              placeholder="Test GET /api/v1/patients/{patient_id} ownership..."
              value={probePatientId}
              onChange={(e) => setProbePatientId(e.target.value)}
            />
            <Button type="submit" variant="secondary">
              Verify Access
            </Button>
          </form>
        </div>

        {probeOutput && (
          <div className="rounded border border-slate-800 bg-[#090c12] px-3 py-2 font-mono text-xs text-sky-300">
            {probeOutput}
          </div>
        )}

        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
          {patients.map((p) => (
            <div
              key={p.id}
              className="rounded border border-slate-800 bg-[#090c12] p-3 text-xs space-y-1"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-sky-300">
                  {p.medical_record_number}
                </span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {p.blood_type}
                </span>
              </div>
              <div className="font-medium text-slate-100">{p.full_name}</div>
              <div className="text-[11px] text-slate-400">DOB: {p.date_of_birth}</div>
              <div className="truncate font-mono text-[10px] text-slate-500" title={p.id}>
                UUID: {p.id}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Endpoint Filter & Table */}
      <Card className="p-3.5">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-500" />
            <Input
              className="pl-8"
              placeholder="Filter endpoints by path..."
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
            />
          </div>
          <Select value={methodFilter} onChange={(e) => setMethodFilter(e.target.value)}>
            <option value="">All HTTP Methods</option>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
          </Select>
        </div>
      </Card>

      <Card className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Method</th>
              <th className="px-4 py-2.5">Path</th>
              <th className="px-4 py-2.5">Module / Domain</th>
              <th className="px-4 py-2.5">Authentication</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filteredEndpoints.map((ep) => (
              <tr key={`${ep.method}-${ep.path}`} className="hover:bg-slate-900/40">
                <td className="px-4 py-2.5">
                  <MethodBadge method={ep.method} />
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-200">
                  {ep.path}
                  {ep.is_training_fixture && (
                    <span className="ml-2 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
                      ISOLATED TRAINING FIXTURE
                    </span>
                  )}
                </td>
                <td className="px-4 py-2.5 text-slate-400">{ep.tags.join(", ")}</td>
                <td className="px-4 py-2.5">
                  {ep.requires_auth ? (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <Lock className="h-3 w-3" />
                      Bearer JWT + RBAC
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-slate-400">
                      <Unlock className="h-3 w-3" />
                      Public / Auth Entry
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
