import React, { useCallback, useEffect, useState } from "react";
import { Activity, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { apiRequest } from "../services/api";
import type { SecurityEventsResponse } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  AlertBanner,
  AnimatedNumber,
  Button,
  Card,
  EmptyState,
  Input,
  MethodBadge,
  PageHeader,
  Select,
  SeverityBadge,
  TableShell,
} from "../components/ui/primitives";

export function SecurityEventsPage() {
  const [data, setData] = useState<SecurityEventsResponse | null>(null);
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [search, setSearch] = useState("");
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (severity) params.set("severity", severity);
      if (eventType) params.set("event_type", eventType);
      if (search.trim()) params.set("search", search.trim());
      params.set("limit", "150");
      const resp = await apiRequest<SecurityEventsResponse>(
        `/security/events?${params.toString()}`,
      );
      setData(resp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load security events.");
    } finally {
      setLoading(false);
    }
  }, [severity, eventType, search]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const eventTypes = Object.keys(data?.aggregations.by_type || {});

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Event Monitoring & Detection"
        description="Real-time audit telemetry, correlation rules, and anomaly alerts (zero secrets or tokens logged)."
        actions={
          <Button variant="secondary" onClick={() => void loadEvents()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh Stream
          </Button>
        }
      />

      {error && (
        <AlertBanner variant="error" onDismiss={() => setError(null)}>
          {error}
        </AlertBanner>
      )}

      {/* Aggregations & Active Detection Rules */}
      {data && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="space-y-4 p-5">
            <div className="flex items-center justify-between text-xs text-[#929AAA]">
              <span>Event Telemetry Summary</span>
              <Activity className="h-4 w-4 text-[#8CA6FF]" />
            </div>
            <div className="flex items-baseline gap-6">
              <div>
                <AnimatedNumber
                  value={data.aggregations.total_events}
                  className="font-mono text-[28px] font-semibold leading-none text-[#F1F3F7]"
                />
                <div className="mt-1.5 text-[11px] text-[#626D7E]">Total Collected Events</div>
              </div>
              <div>
                <AnimatedNumber
                  value={data.aggregations.active_alerts}
                  className="font-mono text-[28px] font-semibold leading-none text-[#E56472]"
                />
                <div className="mt-1.5 text-[11px] text-[#626D7E]">Correlation Alerts Fired</div>
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {Object.entries(data.aggregations.by_severity).map(([sev, cnt]) => (
                <span
                  key={sev}
                  className="surface-inset rounded-md px-2 py-0.5 font-mono text-[10px] text-[#D6DBE5]"
                >
                  {sev}: {cnt}
                </span>
              ))}
            </div>
          </Card>

          <Card className="p-5 lg:col-span-2">
            <div className="mb-3 flex items-center gap-2 text-xs font-semibold tracking-tight text-[#F1F3F7]">
              <ShieldAlert className="h-3.5 w-3.5 text-[#E5AD55]" />
              Active Correlation &amp; Detection Rules
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {data.aggregations.detection_rules.map((r) => (
                <div key={r.rule_id} className="surface-inset rounded-lg p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-semibold text-[#8CA6FF]">
                      {r.rule_id}
                    </span>
                    <SeverityBadge severity={r.alert_severity} />
                  </div>
                  <div className="mt-1.5 font-medium text-[#F1F3F7]">{r.name}</div>
                  <div className="mt-1 text-[11px] text-[#626D7E]">
                    Threshold: ≥{r.threshold}{" "}
                    <span className="font-mono text-[#929AAA]">{r.trigger_event}</span> in{" "}
                    {r.window_seconds}s
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {/* Filter Bar */}
      <Card className="p-3.5">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#626D7E]" />
            <Input
              className="pl-8"
              placeholder="Search description or endpoint..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </Select>
          <Select value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">All Event Types</option>
            {eventTypes.map((et) => (
              <option key={et} value={et}>
                {et}
              </option>
            ))}
          </Select>
        </div>
      </Card>

      {/* Events Table */}
      <TableShell>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.07] bg-[#090B10]/60 text-[10px] font-medium uppercase tracking-[0.07em] text-[#626D7E]">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Event Type</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Description</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.055]">
            {!loading && (!data || data.events.length === 0) ? (
              <tr>
                <td colSpan={6}>
                  <EmptyState
                    icon={<Activity className="h-4 w-4" />}
                    title="No security events match your filter"
                    description="Clear filters or refresh the stream to view recent API audit telemetry."
                  />
                </td>
              </tr>
            ) : (
              data?.events.map((ev) => {
                const isSelected = selectedEventId === ev.id;
                return (
                  <React.Fragment key={ev.id}>
                    <tr
                      onClick={() => setSelectedEventId(isSelected ? null : ev.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? "bg-white/[0.04]" : "hover:bg-white/[0.025]"
                      }`}
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#626D7E]">
                        {formatTimestamp(ev.created_at)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <SeverityBadge severity={ev.severity} />
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#8CA6FF]">
                        {ev.event_type}
                        {ev.detection_rule_id && (
                          <span className="ml-1.5 rounded border border-[#E56472]/25 bg-[#E56472]/[0.12] px-1.5 py-0.5 text-[10px] text-[#F495A0]">
                            {ev.detection_rule_id}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <MethodBadge method={ev.http_method} />
                          <span className="font-mono text-[11px] text-[#D6DBE5]">
                            {ev.endpoint}
                          </span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-[#929AAA]">
                        {ev.source_ip || "internal"}
                      </td>
                      <td className="px-4 py-3 text-[#D6DBE5]">{ev.description}</td>
                    </tr>
                    {isSelected && (
                      <tr className="bg-[#090B10]/70">
                        <td colSpan={6} className="px-6 py-3.5">
                          <div className="mb-1.5 text-[10px] font-medium uppercase tracking-[0.07em] text-[#626D7E]">
                            Sanitized Event Metadata
                          </div>
                          <pre className="surface-inset overflow-x-auto rounded-lg p-3 font-mono text-[11px] leading-relaxed text-[#D6DBE5]">
                            {JSON.stringify(ev.metadata || {}, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </TableShell>
    </div>
  );
}
