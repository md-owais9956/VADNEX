"use client";

import { useCallback } from "react";

import { inputClass } from "./common";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { CaptureSession } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export function sessionLabel(s: CaptureSession): string {
  const source = s.kind === "file" ? (s.source_label ?? s.source) : s.source;
  return `#${s.id} · ${s.kind === "file" ? "File" : "Live"} · ${source} · ${formatDateTime(s.started_at)}`;
}

/**
 * Session selector. `value` null means "most recent session" (the API default).
 * Reloads its list when a capture starts or ends.
 */
export function SessionPicker({
  value,
  onChange,
  label = "Session",
}: {
  value: number | null;
  onChange: (id: number | null) => void;
  label?: string;
}) {
  const { captureVersion } = useLive();
  const fetcher = useCallback((signal: AbortSignal) => api.sessions({ limit: 100 }, signal), []);
  const { data } = useApi(`sessions-picker-${captureVersion}`, fetcher);

  return (
    <label className="flex items-center gap-2 text-xs text-ns-muted">
      {label}
      <select
        className={`${inputClass} max-w-[28rem]`}
        value={value === null ? "" : String(value)}
        onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))}
      >
        <option value="">Most recent</option>
        {data?.items.map((s) => (
          <option key={s.id} value={s.id}>
            {sessionLabel(s)}
          </option>
        ))}
      </select>
    </label>
  );
}
