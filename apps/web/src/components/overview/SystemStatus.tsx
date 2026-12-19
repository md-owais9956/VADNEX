import { KeyValue, Panel } from "@/components/ui/Panel";
import { StatusDot, type Tone } from "@/components/ui/StatusDot";
import type { HealthResponse } from "@/lib/api";

const OVERALL: Record<HealthResponse["status"], { tone: Tone; text: string }> = {
  ok: { tone: "ok", text: "All components healthy" },
  degraded: { tone: "warn", text: "Degraded: capture engine unavailable" },
  error: { tone: "error", text: "Database unreachable" },
};

function cxxLabel(std: number): string {
  if (std >= 202302) return "C++23";
  if (std >= 202002) return "C++20";
  return String(std);
}

export function SystemStatus({ health }: { health: HealthResponse }) {
  const { api, database, engine } = health.components;
  const overall = OVERALL[health.status];

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Panel
        title="Backend API"
        aside={<StatusDot tone="ok" label="API healthy" />}
      >
        <dl>
          <KeyValue k="Status" v={overall.text} />
          <KeyValue k="Version" v={api.version} mono />
          <KeyValue k="Environment" v={health.environment} />
          <KeyValue k="Uptime" v={`${Math.floor(health.uptime_seconds)} s`} mono />
        </dl>
      </Panel>

      <Panel
        title="Database"
        aside={<StatusDot tone={database.status === "ok" ? "ok" : "error"} label={`Database ${database.status}`} />}
      >
        <dl>
          <KeyValue k="Status" v={database.status === "ok" ? "Reachable" : "Unreachable"} />
          <KeyValue k="Dialect" v={database.dialect} mono />
          {database.detail && <KeyValue k="Detail" v={database.detail} mono />}
        </dl>
      </Panel>

      <Panel
        title="Capture engine"
        aside={
          <StatusDot
            tone={engine.status === "ok" ? "ok" : engine.status === "unavailable" ? "warn" : "error"}
            label={`Engine ${engine.status}`}
          />
        }
      >
        {engine.info ? (
          <dl>
            <KeyValue k="Version" v={engine.info.version} mono />
            <KeyValue k="Compiler" v={`${engine.info.build.compiler} · ${cxxLabel(engine.info.build.cxx_standard)}`} mono />
            <KeyValue k="Platform" v={`${engine.info.build.platform} / ${engine.info.build.architecture}`} mono />
            <KeyValue
              k="Capture library"
              v={
                engine.info.capabilities.pcap_backend === "none"
                  ? "Not installed"
                  : (engine.info.capabilities.pcap_version ?? engine.info.capabilities.pcap_backend)
              }
              mono
            />
            <KeyValue k="Live capture" v={engine.info.capabilities.live_capture ? "Available" : "Unavailable"} />
            <KeyValue
              k="Offline (.pcap / .pcapng)"
              v={engine.info.capabilities.offline_capture ? "Available" : "Unavailable"}
            />
            {!engine.info.capabilities.live_capture && engine.info.capabilities.live_capture_detail && (
              <p className="mt-2 text-[11px] text-ns-faint">{engine.info.capabilities.live_capture_detail}</p>
            )}
          </dl>
        ) : (
          <p className="text-sm text-ns-muted">
            {engine.status === "unavailable" ? "Engine not found." : "Engine error."}{" "}
            <span className="text-ns-faint">{engine.detail}</span>
          </p>
        )}
      </Panel>
    </div>
  );
}
