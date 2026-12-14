import React, { useCallback, useEffect, useState } from "react";
import { Activity, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { apiRequest } from "../services/api";
import type { SecurityEventsResponse } from "../types/api";
import { formatTimestamp } from "../utils/cn";
import {
  Button,
  Card,
  Input,
  MethodBadge,
  Select,
  SeverityBadge,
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
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">
            Security Event Monitoring &amp; Detection
          </h1>
          <p className="text-xs text-slate-400">
            Real-time audit telemetry, correlation rules, and anomaly alerts (zero secrets or tokens
            logged).
          </p>
        </div>
        <Button variant="secondary" onClick={() => void loadEvents()} disabled={loading}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Stream
        </Button>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Aggregations & Active Detection Rules */}
      {data && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="p-4 space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Event Telemetry Summary</span>
              <Activity className="h-4 w-4 text-sky-400" />
            </div>
            <div className="flex items-baseline gap-4">
              <div>
                <div className="font-mono text-2xl font-semibold text-white">
                  {data.aggregations.total_events}
                </div>
                <div className="text-[11px] text-slate-400">Total Collected Events</div>
              </div>
              <div>
                <div className="font-mono text-2xl font-semibold text-rose-400">
                  {data.aggregations.active_alerts}
                </div>
                <div className="text-[11px] text-slate-400">Correlation Alerts Fired</div>
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {Object.entries(data.aggregations.by_severity).map(([sev, cnt]) => (
                <span
                  key={sev}
                  className="rounded border border-slate-800 bg-[#090c12] px-2 py-0.5 font-mono text-[10px] text-slate-300"
                >
                  {sev}: {cnt}
                </span>
              ))}
            </div>
          </Card>

          <Card className="p-4 lg:col-span-2">
            <div className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              Active Correlation &amp; Detection Rules
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {data.aggregations.detection_rules.map((r) => (
                <div
                  key={r.rule_id}
                  className="rounded border border-slate-800 bg-[#090c12] p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] font-semibold text-sky-300">
                      {r.rule_id}
                    </span>
                    <SeverityBadge severity={r.alert_severity} />
                  </div>
                  <div className="mt-1 font-medium text-slate-200">{r.name}</div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    Threshold: ≥{r.threshold} <span className="font-mono">{r.trigger_event}</span>{" "}
                    in {r.window_seconds}s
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
            <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-500" />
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
      <Card className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090c12] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Event Type</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Description</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {data?.events.map((ev) => {
              const isSelected = selectedEventId === ev.id;
              return (
                <React.Fragment key={ev.id}>
                  <tr
                    onClick={() => setSelectedEventId(isSelected ? null : ev.id)}
                    className="cursor-pointer hover:bg-slate-900/60"
                  >
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(ev.created_at)}
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-sky-300">
                      {ev.event_type}
                      {ev.detection_rule_id && (
                        <span className="ml-1.5 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-300">
                          {ev.detection_rule_id}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <MethodBadge method={ev.http_method} />
                        <span className="font-mono text-[11px] text-slate-300">{ev.endpoint}</span>
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {ev.source_ip || "internal"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{ev.description}</td>
                  </tr>
                  {isSelected && (
                    <tr className="bg-[#080b11]">
                      <td colSpan={6} className="px-6 py-3">
                        <div className="mb-1 text-[11px] font-semibold text-slate-400">
                          Sanitized Event Metadata
                        </div>
                        <pre className="overflow-x-auto rounded border border-slate-800 bg-[#05070b] p-2.5 font-mono text-[11px] text-slate-300">
                          {JSON.stringify(ev.metadata || {}, null, 2)}
                        </pre>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
