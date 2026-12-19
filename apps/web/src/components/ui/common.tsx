"use client";

import type { ReactNode } from "react";

import type { ApiError } from "@/lib/api";
import type { SessionStatus, Severity } from "@/lib/types";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-lg font-semibold">{title}</h1>
        {subtitle && <p className="text-sm text-ns-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/** Stat tile: label, value (proportional figures), optional caption. */
export function StatTile({ label, value, caption }: { label: string; value: ReactNode; caption?: ReactNode }) {
  return (
    <div className="rounded-md border border-ns-border bg-ns-surface px-4 py-3">
      <p className="text-xs text-ns-muted">{label}</p>
      <p className="ns-figure mt-1 text-xl font-semibold text-ns-text">{value}</p>
      {caption && <p className="mt-0.5 text-[11px] text-ns-faint">{caption}</p>}
    </div>
  );
}

export function ErrorBanner({ error, title = "Request failed" }: { error: ApiError | Error; title?: string }) {
  return (
    <div role="alert" className="rounded-md border border-ns-error/40 bg-ns-error/10 px-4 py-3 text-sm">
      <p className="font-medium text-ns-error">{title}</p>
      <p className="mt-1 text-ns-muted">{error.message}</p>
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn"; children: ReactNode }) {
  return (
    <div
      className={`rounded-md border px-4 py-3 text-sm ${
        tone === "warn" ? "border-ns-warn/40 bg-ns-warn/10 text-ns-text" : "border-ns-border bg-ns-surface text-ns-muted"
      }`}
    >
      {children}
    </div>
  );
}

export function Loading({ text = "Loading…" }: { text?: string }) {
  return (
    <p role="status" className="py-6 text-sm text-ns-muted">
      {text}
    </p>
  );
}

export const buttonClass =
  "rounded border border-ns-border-strong px-3 py-1 text-xs text-ns-muted hover:border-ns-accent hover:text-ns-text disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:border-ns-border-strong disabled:hover:text-ns-muted";

export const primaryButtonClass =
  "rounded border border-ns-accent bg-ns-accent/15 px-3 py-1 text-xs font-medium text-ns-text hover:bg-ns-accent/25 disabled:cursor-not-allowed disabled:opacity-50";

export const dangerButtonClass =
  "rounded border border-ns-error/60 px-3 py-1 text-xs text-ns-error hover:bg-ns-error/10 disabled:cursor-not-allowed disabled:opacity-50";

export const inputClass =
  "rounded border border-ns-border-strong bg-ns-bg px-2 py-1 text-xs text-ns-text placeholder:text-ns-faint focus:border-ns-accent focus:outline-none";

const SEVERITY: Record<Severity, { label: string; icon: string; color: string }> = {
  high: { label: "High", icon: "▲", color: "var(--color-ns-sev-high)" },
  medium: { label: "Medium", icon: "◆", color: "var(--color-ns-sev-medium)" },
  low: { label: "Low", icon: "●", color: "var(--color-ns-sev-low)" },
  info: { label: "Info", icon: "○", color: "var(--color-ns-sev-info)" },
};

/** Severity: colour plus a distinct shape plus the word. Never colour alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY[severity];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs text-ns-text">
      <span aria-hidden="true" style={{ color: s.color }} className="text-[10px] leading-none">
        {s.icon}
      </span>
      {s.label}
    </span>
  );
}

const STATUS: Record<SessionStatus, { label: string; icon: string; color: string }> = {
  starting: { label: "Starting", icon: "◌", color: "var(--color-ns-warn)" },
  running: { label: "Running", icon: "●", color: "var(--color-ns-ok)" },
  completed: { label: "Completed", icon: "✓", color: "var(--color-ns-muted)" },
  stopped: { label: "Stopped", icon: "■", color: "var(--color-ns-muted)" },
  failed: { label: "Failed", icon: "✕", color: "var(--color-ns-error)" },
};

export function SessionStatusBadge({ status }: { status: SessionStatus }) {
  const s = STATUS[status];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs text-ns-text">
      <span aria-hidden="true" style={{ color: s.color }} className="text-[10px] leading-none">
        {s.icon}
      </span>
      {s.label}
    </span>
  );
}
