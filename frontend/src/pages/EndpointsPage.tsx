import React, { useCallback, useEffect, useState } from "react";
import { Lock, Network, Search, Unlock } from "lucide-react";
import { apiRequest } from "../services/api";
import type { EndpointCatalogItem, PatientRecord } from "../types/api";
import {
  Button,
  Card,
  EmptyState,
  Input,
  MethodBadge,
  PageHeader,
  Select,
  TableShell,
} from "../components/ui/primitives";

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
      <PageHeader
        title="API Endpoint Inventory & DemoHealth Sandbox"
        description="Live OpenAPI route catalog inspected from FastAPI plus interactive DemoHealth synthetic clinical records."
      />

      {/* DemoHealth Clinical Records Sandbox */}
      <Card className="space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold tracking-tight text-[#F1F3F7]">
              DemoHealth Synthetic Clinical Sandbox
            </h2>
            <p className="mt-0.5 text-xs text-[#929AAA]">
              Displays synthetic records visible to your RBAC identity. Test parameterized search or
              verify BOLA ownership isolation by UUID.
            </p>
          </div>
          <span className="rounded-md border border-[#46C893]/25 bg-[#46C893]/[0.1] px-2 py-0.5 font-mono text-[10px] font-medium text-[#7BE0B5]">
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
          <div className="surface-inset rounded-lg px-3.5 py-2.5 font-mono text-xs text-[#9AB4FF]">
            {probeOutput}
          </div>
        )}

        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
          {patients.map((p) => (
            <div
              key={p.id}
              className="surface-inset space-y-1.5 rounded-xl p-3.5 text-xs transition-colors hover:border-white/[0.12]"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-[#8CA6FF]">
                  {p.medical_record_number}
                </span>
                <span className="rounded-md border border-white/[0.08] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#D6DBE5]">
                  {p.blood_type}
                </span>
              </div>
              <div className="font-medium text-[#F1F3F7]">{p.full_name}</div>
              <div className="text-[11px] text-[#929AAA]">DOB: {p.date_of_birth}</div>
              <div className="truncate font-mono text-[10px] text-[#626D7E]" title={p.id}>
                UUID: {p.id}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Endpoint Filter */}
      <Card className="p-3.5">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#626D7E]" />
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

      {/* Endpoint Table */}
      <TableShell>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.07] bg-[#090B10]/60 text-[10px] font-medium uppercase tracking-[0.07em] text-[#626D7E]">
            <tr>
              <th className="px-4 py-3">Method</th>
              <th className="px-4 py-3">Path</th>
              <th className="px-4 py-3">Module / Domain</th>
              <th className="px-4 py-3">Authentication</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.055]">
            {filteredEndpoints.length === 0 ? (
              <tr>
                <td colSpan={4}>
                  <EmptyState
                    icon={<Network className="h-4 w-4" />}
                    title="No endpoints match your filter"
                    description="Try clearing the path search or HTTP method filter."
                  />
                </td>
              </tr>
            ) : (
              filteredEndpoints.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`} className="transition-colors hover:bg-white/[0.025]">
                  <td className="whitespace-nowrap px-4 py-3">
                    <MethodBadge method={ep.method} />
                  </td>
                  <td className="px-4 py-3 font-mono text-[#F1F3F7]">
                    {ep.path}
                    {ep.is_training_fixture && (
                      <span className="ml-2 rounded border border-[#E5AD55]/25 bg-[#E5AD55]/[0.1] px-1.5 py-0.5 text-[10px] text-[#F1C980]">
                        ISOLATED TRAINING FIXTURE
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-[#929AAA]">{ep.tags.join(", ")}</td>
                  <td className="whitespace-nowrap px-4 py-3">
                    {ep.requires_auth ? (
                      <span className="inline-flex items-center gap-1.5 text-[#46C893]">
                        <Lock className="h-3 w-3" />
                        Bearer JWT + RBAC
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-[#929AAA]">
                        <Unlock className="h-3 w-3" />
                        Public / Auth Entry
                      </span>
                    )}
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
