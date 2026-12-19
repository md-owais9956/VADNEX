"use client";

import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";

import { Panel } from "@/components/ui/Panel";
import { ErrorBanner, Loading, PageHeader, buttonClass, inputClass, primaryButtonClass } from "@/components/ui/common";
import { ApiError, api } from "@/lib/api";
import type { DetectionSettings, RuntimeSettings } from "@/lib/types";
import { useApi } from "@/lib/useApi";

type NumberKey<T> = { [K in keyof T]: T[K] extends number ? K : never }[keyof T];

function Field({ label, help, children }: { label: string; help?: string; children: ReactNode }) {
  return (
    <label className="grid gap-1 py-2 sm:grid-cols-[1fr_12rem] sm:items-center sm:gap-4">
      <span>
        <span className="block text-sm text-ns-text">{label}</span>
        {help && <span className="block text-[11px] text-ns-faint">{help}</span>}
      </span>
      {children}
    </label>
  );
}

function Toggle({ label, help, checked, onChange }: { label: string; help?: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-start gap-3 py-2">
      <input type="checkbox" className="mt-1" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="block text-sm text-ns-text">{label}</span>
        {help && <span className="block text-[11px] text-ns-faint">{help}</span>}
      </span>
    </label>
  );
}

export function SettingsPage() {
  const fetcher = useCallback((s: AbortSignal) => api.settings(s), []);
  const loaded = useApi("settings", fetcher);
  const [form, setForm] = useState<RuntimeSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  useEffect(() => {
    if (loaded.data) setForm(loaded.data);
  }, [loaded.data]);

  if (loaded.error && !loaded.data) return <ErrorBanner error={loaded.error} title="Could not load settings" />;
  if (!form) return <Loading />;

  const num = <K extends NumberKey<RuntimeSettings>>(key: K, min: number, max: number) => (
    <input
      type="number"
      className={`${inputClass} w-full text-right font-mono`}
      min={min}
      max={max}
      value={Number.isFinite(form[key]) ? form[key] : ""}
      onChange={(e) => {
        setSaved(false);
        setForm({ ...form, [key]: e.target.value === "" ? Number.NaN : Number(e.target.value) });
      }}
      required
    />
  );
  const det = <K extends NumberKey<DetectionSettings>>(key: K, min: number, max: number, step = 1) => (
    <input
      type="number"
      className={`${inputClass} w-full text-right font-mono`}
      min={min}
      max={max}
      step={step}
      value={Number.isFinite(form.detection[key]) ? form.detection[key] : ""}
      onChange={(e) => {
        setSaved(false);
        setForm({
          ...form,
          detection: { ...form.detection, [key]: e.target.value === "" ? Number.NaN : Number(e.target.value) },
        });
      }}
      required
    />
  );
  const flag = (key: "new_device_alerts" | "arp_conflict_alerts" | "capture_drop_alerts") => ({
    checked: form.detection[key],
    onChange: (v: boolean) => {
      setSaved(false);
      setForm({ ...form, detection: { ...form.detection, [key]: v } });
    },
  });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const body: RuntimeSettings = {
        ...form,
        default_interface: form.default_interface?.trim() || null,
        default_filter: form.default_filter?.trim() || null,
      };
      const result = await api.saveSettings(body);
      setForm(result);
      setSaved(true);
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(String(err), null));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-4">
      <PageHeader
        title="Settings"
        subtitle="Stored in the NetScope database and applied to the next capture session"
        actions={
          <>
            <button
              type="button"
              className={buttonClass}
              onClick={() => {
                if (loaded.data) setForm(loaded.data);
                setSaved(false);
                setError(null);
              }}
            >
              Discard changes
            </button>
            <button type="submit" className={primaryButtonClass} disabled={saving}>
              {saving ? "Saving…" : "Save settings"}
            </button>
          </>
        }
      />
      {error && <ErrorBanner error={error} title="Settings were not saved" />}
      {saved && (
        <p role="status" className="text-sm text-ns-ok">
          Settings saved.
        </p>
      )}
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Capture defaults">
          <Field label="Default interface" help="Preselected on the Capture page (exact interface name)">
            <input
              className={`${inputClass} w-full font-mono`}
              value={form.default_interface ?? ""}
              maxLength={512}
              onChange={(e) => {
                setSaved(false);
                setForm({ ...form, default_interface: e.target.value });
              }}
            />
          </Field>
          <Field label="Default capture filter" help="BPF expression, e.g. not port 22">
            <input
              className={`${inputClass} w-full font-mono`}
              value={form.default_filter ?? ""}
              maxLength={1024}
              onChange={(e) => {
                setSaved(false);
                setForm({ ...form, default_filter: e.target.value });
              }}
            />
          </Field>
          <Toggle
            label="Promiscuous mode by default"
            help="Also capture frames not addressed to this machine (where the network allows it)"
            checked={form.promiscuous}
            onChange={(v) => {
              setSaved(false);
              setForm({ ...form, promiscuous: v });
            }}
          />
          <Field label="Packet summaries per second (live)" help="Stored for the Packet Explorer; statistics always count every packet. 0 stores none.">
            {num("packet_rate_live", 0, 10_000)}
          </Field>
          <Field label="Packet summaries per second of traffic (files)">{num("packet_rate_file", 0, 100_000)}</Field>
        </Panel>
        <Panel title="Retention">
          <Field label="Keep packet metadata (hours)" help="Counted from the session start">
            {num("retention_packet_hours", 1, 24 * 365)}
          </Field>
          <Field label="Keep sessions and statistics (days)" help="Also removes the session's alerts">
            {num("retention_session_days", 1, 3650)}
          </Field>
          <p className="mt-2 text-[11px] text-ns-faint">
            Retention runs in the background every few minutes. Devices and endpoints not seen in any remaining session
            are removed with it.
          </p>
        </Panel>
        <Panel title="Detection thresholds" className="xl:col-span-2">
          <div className="grid gap-x-8 lg:grid-cols-2">
            <div>
              <Field label="Port scan: distinct ports" help="TCP ports probed with SYNs by one host in one second">
                {det("port_scan_ports", 5, 65535)}
              </Field>
              <Field label="Host sweep: distinct hosts" help="Hosts probed (SYN or ICMP echo) by one host in one second">
                {det("host_sweep_hosts", 5, 65535)}
              </Field>
              <Field label="ARP scan: distinct targets" help="Addresses ARP-requested by one host in one second">
                {det("arp_scan_targets", 5, 65535)}
              </Field>
              <Field label="SYN flood: SYNs per second" help="From one host">
                {det("syn_flood_rate", 10, 10_000_000)}
              </Field>
            </div>
            <div>
              <Field label="Traffic spike: factor" help="Throughput above this multiple of the recent average">
                {det("traffic_spike_factor", 1.5, 1000, 0.5)}
              </Field>
              <Field label="Traffic spike: minimum bytes/s" help="Smaller spikes are ignored">
                {det("traffic_spike_min_bytes", 1000, Number.MAX_SAFE_INTEGER)}
              </Field>
              <Field label="DNS failures: NXDOMAIN per second">{det("dns_nxdomain_rate", 1, 1_000_000)}</Field>
              <Field label="Malformed packets per second">{det("malformed_rate", 1, 1_000_000)}</Field>
            </div>
          </div>
          <div className="mt-2 grid gap-x-8 border-t border-ns-border pt-2 lg:grid-cols-3">
            <Toggle label="New device alerts" help="Live captures only: a MAC not seen in earlier sessions" {...flag("new_device_alerts")} />
            <Toggle label="Address conflict alerts" help="One IP claimed by two MACs via ARP/NDP" {...flag("arp_conflict_alerts")} />
            <Toggle label="Capture drop alerts" help="When the driver or engine drops packets" {...flag("capture_drop_alerts")} />
          </div>
        </Panel>
      </div>
    </form>
  );
}
