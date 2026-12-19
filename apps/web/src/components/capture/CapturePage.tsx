"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { KeyValue, Panel } from "@/components/ui/Panel";
import { DataTable, type Column } from "@/components/ui/DataTable";
import {
  ErrorBanner,
  Notice,
  PageHeader,
  SessionStatusBadge,
  buttonClass,
  dangerButtonClass,
  inputClass,
  primaryButtonClass,
} from "@/components/ui/common";
import { ApiError, api, importCapture } from "@/lib/api";
import { formatBitRate, formatBytes, formatDateTime, formatDuration, formatNumber, formatPercent } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { CaptureSession, CaptureStatus } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const MAX_UPLOAD_MIB = 512;

function sessionDuration(s: CaptureSession): number | null {
  const start = s.first_packet_at ?? s.started_at;
  const end = s.last_packet_at ?? s.ended_at;
  if (!start || !end) return null;
  return Math.max(0, (new Date(end).getTime() - new Date(start).getTime()) / 1000);
}

function CurrentSession({ status, onStopped }: { status: CaptureStatus; onStopped: () => void }) {
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const s = status.session;
  const live = status.live;
  if (!status.active || !s) {
    return <p className="text-sm text-ns-muted">No capture is running.</p>;
  }
  const stop = async () => {
    setStopping(true);
    setError(null);
    try {
      await api.stopCapture();
      onStopped();
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(String(err), null));
    } finally {
      setStopping(false);
    }
  };
  const dropped = (live?.dropped_kernel ?? 0) + (live?.dropped_queue ?? 0);
  return (
    <div className="space-y-3">
      <dl>
        <KeyValue k="Session" v={`#${s.id}`} mono />
        <KeyValue k="Source" v={s.kind === "file" ? `File · ${s.source_label ?? s.source}` : `Interface · ${s.source}`} />
        {s.filter && <KeyValue k="Filter" v={s.filter} mono />}
        <KeyValue k="Status" v={<SessionStatusBadge status={s.status} />} />
        <KeyValue k="Elapsed" v={formatDuration(live?.elapsed_seconds)} mono />
        <KeyValue k="Packets" v={formatNumber(live?.packets ?? s.packets)} mono />
        <KeyValue k="Bytes" v={formatBytes(live?.bytes ?? s.bytes)} mono />
        {s.kind === "live" && <KeyValue k="Last second" v={formatBitRate(live?.last_window_bytes)} mono />}
        <KeyValue
          k="Dropped"
          v={
            dropped > 0
              ? `${formatNumber(dropped)} (kernel ${formatNumber(live?.dropped_kernel)}, queue ${formatNumber(live?.dropped_queue)})`
              : "0"
          }
          mono
        />
        <KeyValue k="Packet summaries stored" v={formatNumber(live?.packets_stored ?? s.packets_stored)} mono />
      </dl>
      {error && <ErrorBanner error={error} title="Could not stop the capture" />}
      <button type="button" className={dangerButtonClass} onClick={() => void stop()} disabled={stopping || live?.stop_requested}>
        {stopping || live?.stop_requested ? "Stopping…" : s.kind === "file" ? "Cancel analysis" : "Stop capture"}
      </button>
    </div>
  );
}

function LiveCaptureForm({ status, onStarted }: { status: CaptureStatus | null; onStarted: () => void }) {
  const fetchInterfaces = useCallback((signal: AbortSignal) => api.interfaces(signal), []);
  const fetchSettings = useCallback((signal: AbortSignal) => api.settings(signal), []);
  const interfaces = useApi("interfaces", fetchInterfaces);
  const settings = useApi("settings", fetchSettings);

  const [iface, setIface] = useState("");
  const [filter, setFilter] = useState("");
  const [promisc, setPromisc] = useState(false);
  const [duration, setDuration] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const prefilled = useRef(false);

  useEffect(() => {
    // Settings only supply defaults: if they fail to load, still select an interface.
    if (prefilled.current || !interfaces.data || settings.loading) return;
    prefilled.current = true;
    const names = interfaces.data.interfaces.map((i) => i.name);
    const preferred = settings.data?.default_interface;
    setIface(preferred && names.includes(preferred) ? preferred : (names[0] ?? ""));
    setFilter(settings.data?.default_filter ?? "");
    setPromisc(settings.data?.promiscuous ?? false);
  }, [interfaces.data, settings.data, settings.loading]);

  if (interfaces.loading) return <p className="text-sm text-ns-muted">Looking for capture interfaces…</p>;
  if (interfaces.error && !interfaces.data) return <ErrorBanner error={interfaces.error} />;
  const data = interfaces.data;
  if (!data) return null;
  if (!data.available) {
    return (
      <Notice tone="warn">
        <p className="font-medium">Live capture is unavailable on this machine.</p>
        <p className="mt-1 text-ns-muted">{data.detail ?? status?.live_capture_detail ?? "No capture library found."}</p>
        <p className="mt-2 text-xs text-ns-faint">
          Windows: install Npcap from npcap.com (optionally with “Restrict driver access to Administrators” off to
          capture without elevation). Linux: install libpcap and grant the engine CAP_NET_RAW. File import below works
          without either.
        </p>
      </Notice>
    );
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const seconds = duration.trim() ? Number(duration) : null;
      await api.startCapture({
        interface: iface,
        filter: filter.trim() || null,
        promiscuous: promisc,
        duration_seconds: seconds && Number.isFinite(seconds) && seconds > 0 ? Math.round(seconds) : null,
      });
      onStarted();
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(String(err), null));
    } finally {
      setBusy(false);
    }
  };

  const selected = data.interfaces.find((i) => i.name === iface);
  const running = status?.active ?? false;

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3">
      <p className="text-xs text-ns-faint">
        {data.pcap_version ?? data.pcap_backend} · {data.interfaces.length} interface
        {data.interfaces.length === 1 ? "" : "s"}
      </p>
      <label className="block text-xs text-ns-muted">
        Interface
        <select
          className={`${inputClass} mt-1 block w-full`}
          value={iface}
          onChange={(e) => setIface(e.target.value)}
          required
        >
          {data.interfaces.map((i) => (
            <option key={i.name} value={i.name}>
              {i.description || i.name}
              {i.loopback ? " (loopback)" : ""}
              {i.up ? "" : " (down)"}
            </option>
          ))}
        </select>
      </label>
      {selected && (
        <p className="font-mono text-[11px] text-ns-faint">
          {selected.name}
          {selected.addresses.length > 0 &&
            ` · ${selected.addresses.map((a) => (a.prefix_length !== null ? `${a.address}/${a.prefix_length}` : a.address)).join(", ")}`}
        </p>
      )}
      <label className="block text-xs text-ns-muted">
        Capture filter (BPF, optional)
        <input
          className={`${inputClass} mt-1 block w-full font-mono`}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="tcp port 443 or udp port 53"
          maxLength={1024}
        />
      </label>
      <div className="flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-2 text-xs text-ns-muted">
          <input type="checkbox" checked={promisc} onChange={(e) => setPromisc(e.target.checked)} />
          Promiscuous mode
        </label>
        <label className="flex items-center gap-2 text-xs text-ns-muted">
          Stop after
          <input
            className={`${inputClass} w-20`}
            type="number"
            min={1}
            value={duration}
            onChange={(e) => setDuration(e.target.value)}
            placeholder="∞"
          />
          seconds
        </label>
      </div>
      {error && <ErrorBanner error={error} title="Could not start the capture" />}
      <button type="submit" className={primaryButtonClass} disabled={busy || running || !iface}>
        {busy ? "Starting…" : "Start live capture"}
      </button>
      {running && <p className="text-xs text-ns-faint">Stop the running session to start another.</p>}
    </form>
  );
}

function ImportForm({ disabled, onImported }: { disabled: boolean; onImported: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [filter, setFilter] = useState("");
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const abortRef = useRef<(() => void) | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const tooLarge = file !== null && file.size > MAX_UPLOAD_MIB * 1024 * 1024;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setError(null);
    setProgress(0);
    const upload = importCapture(file, {
      filename: file.name.slice(0, 200) || "capture.pcap",
      filter: filter.trim() || undefined,
      onProgress: setProgress,
    });
    abortRef.current = upload.abort;
    try {
      await upload.promise;
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
      onImported();
    } catch (err) {
      if (!(err instanceof ApiError && err.code === "aborted")) {
        setError(err instanceof ApiError ? err : new ApiError(String(err), null));
      }
    } finally {
      abortRef.current = null;
      setProgress(null);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3">
      <p className="text-xs text-ns-faint">
        Analyze a .pcap or .pcapng file (up to {MAX_UPLOAD_MIB} MiB). The file is deleted after analysis; only
        metadata is kept.
      </p>
      <label className="block text-xs text-ns-muted">
        Capture file
        <input
          ref={inputRef}
          type="file"
          accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap"
          className="mt-1 block w-full text-xs text-ns-muted file:mr-3 file:rounded file:border file:border-ns-border-strong file:bg-ns-raised file:px-2 file:py-1 file:text-xs file:text-ns-text"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
      </label>
      {file && (
        <p className="font-mono text-[11px] text-ns-faint">
          {file.name} · {formatBytes(file.size)}
          {tooLarge && <span className="text-ns-error"> · larger than {MAX_UPLOAD_MIB} MiB</span>}
        </p>
      )}
      <label className="block text-xs text-ns-muted">
        Filter (BPF, optional; needs Npcap or libpcap)
        <input
          className={`${inputClass} mt-1 block w-full font-mono`}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="not arp"
          maxLength={1024}
        />
      </label>
      {progress !== null && (
        <div className="space-y-1">
          <div
            role="progressbar"
            aria-label="Upload progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(progress * 100)}
            className="h-1.5 w-full overflow-hidden rounded-full bg-ns-accent-dim/40"
          >
            <div className="h-full rounded-full bg-ns-accent" style={{ width: `${progress * 100}%` }} />
          </div>
          <p className="text-[11px] text-ns-faint">
            {progress < 1 ? `Uploading… ${formatPercent(progress, 0)}` : "Upload complete, starting analysis…"}
          </p>
        </div>
      )}
      {error && <ErrorBanner error={error} title="Import failed" />}
      <div className="flex gap-2">
        <button type="submit" className={primaryButtonClass} disabled={!file || tooLarge || disabled || progress !== null}>
          Import and analyze
        </button>
        {progress !== null && (
          <button type="button" className={buttonClass} onClick={() => abortRef.current?.()}>
            Cancel upload
          </button>
        )}
      </div>
      {disabled && <p className="text-xs text-ns-faint">A capture session is running; wait for it to finish.</p>}
    </form>
  );
}

function SessionsTable({ version, onChanged }: { version: number; onChanged: () => void }) {
  const fetcher = useCallback((signal: AbortSignal) => api.sessions({ limit: 100 }, signal), []);
  const { data, error } = useApi(`sessions-${version}`, fetcher);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [deleteError, setDeleteError] = useState<ApiError | null>(null);

  const remove = async (s: CaptureSession) => {
    if (!window.confirm(`Delete session #${s.id} and all packets, statistics and alerts collected in it?`)) return;
    setDeleting(s.id);
    setDeleteError(null);
    try {
      await api.deleteSession(s.id);
      onChanged();
    } catch (err) {
      setDeleteError(err instanceof ApiError ? err : new ApiError(String(err), null));
    } finally {
      setDeleting(null);
    }
  };

  const columns: Column<CaptureSession>[] = [
    { key: "id", header: "#", cell: (s) => s.id, mono: true },
    { key: "kind", header: "Type", cell: (s) => (s.kind === "file" ? "File" : "Live") },
    {
      key: "source",
      header: "Source",
      cell: (s) => (
        <span title={s.error ?? undefined}>
          {s.kind === "file" ? (s.source_label ?? s.source) : s.source}
          {s.filter && <span className="ml-1 font-mono text-ns-faint">[{s.filter}]</span>}
        </span>
      ),
    },
    { key: "status", header: "Status", cell: (s) => <SessionStatusBadge status={s.status} /> },
    { key: "started", header: "Started", cell: (s) => formatDateTime(s.started_at), mono: true },
    { key: "duration", header: "Traffic span", cell: (s) => formatDuration(sessionDuration(s)), align: "right", mono: true },
    { key: "packets", header: "Packets", cell: (s) => formatNumber(s.packets), align: "right", mono: true },
    { key: "bytes", header: "Bytes", cell: (s) => formatBytes(s.bytes), align: "right", mono: true },
    {
      key: "dropped",
      header: "Dropped",
      cell: (s) => formatNumber(s.dropped_kernel + s.dropped_queue),
      align: "right",
      mono: true,
    },
    {
      key: "actions",
      header: "",
      align: "right",
      cell: (s) => (
        <span className="flex justify-end gap-2">
          <Link href={`/reports?session=${s.id}`} className="text-ns-accent hover:underline">
            Report
          </Link>
          <button
            type="button"
            className="text-ns-faint hover:text-ns-error disabled:opacity-50"
            onClick={() => void remove(s)}
            disabled={deleting === s.id || s.status === "running" || s.status === "starting"}
            aria-label={`Delete session ${s.id}`}
          >
            Delete
          </button>
        </span>
      ),
    },
  ];

  return (
    <Panel title="Sessions" aside={data && <span className="text-xs text-ns-faint">{data.total} total</span>}>
      {error && !data && <ErrorBanner error={error} />}
      {deleteError && <ErrorBanner error={deleteError} title="Delete failed" />}
      {data && (
        <>
          <DataTable
            columns={columns}
            rows={data.items}
            rowKey={(s) => s.id}
            empty="No sessions yet. Start a capture or import a file above."
          />
          {data.items.some((s) => s.status === "failed") && (
            <p className="mt-2 text-[11px] text-ns-faint">Hover a failed session’s source to see the error.</p>
          )}
        </>
      )}
    </Panel>
  );
}

export function CapturePage() {
  const { captureVersion, capture } = useLive();
  const [localVersion, setLocalVersion] = useState(0);
  const bump = useCallback(() => setLocalVersion((v) => v + 1), []);
  const fetchStatus = useCallback((signal: AbortSignal) => api.captureStatus(signal), []);
  const status = useApi(`capture-status-${captureVersion}-${localVersion}`, fetchStatus, {
    pollMs: capture.active ? 2000 : 15000,
  });
  const version = captureVersion + localVersion;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Capture"
        subtitle="Live capture on a local interface, or offline analysis of a capture file"
      />
      <Notice>
        Capture only on networks you own or are authorized to monitor. NetScope stores packet metadata (addresses,
        ports, protocol fields), never payloads.
      </Notice>
      {status.error && !status.data && <ErrorBanner error={status.error} title="Backend unavailable" />}
      {capture.status === "failed" && capture.error && (
        <ErrorBanner error={new Error(capture.error)} title={`Session #${capture.sessionId} failed`} />
      )}
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Current session">
          {status.data ? <CurrentSession status={status.data} onStopped={bump} /> : <p className="text-sm text-ns-muted">…</p>}
        </Panel>
        <Panel title="Live capture">
          <LiveCaptureForm status={status.data} onStarted={bump} />
        </Panel>
        <Panel title="Import capture file">
          <ImportForm disabled={status.data?.active ?? false} onImported={bump} />
        </Panel>
      </div>
      <SessionsTable version={version} onChanged={bump} />
    </div>
  );
}
