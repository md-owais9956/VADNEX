"use client";

import { useState, type ReactNode } from "react";

import { DataTable, type Column } from "@/components/ui/DataTable";

/**
 * A chart panel with a "Table" toggle: every chart has an accessible table
 * twin carrying the same values.
 */
export function ChartCard<Row>({
  title,
  subtitle,
  children,
  columns,
  rows,
  rowKey,
  aside,
  dim = false,
  className = "",
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
  columns: Column<Row>[];
  rows: readonly Row[];
  rowKey: (row: Row, index: number) => string | number;
  aside?: ReactNode;
  /** Holds the previous render at reduced opacity while refetching. */
  dim?: boolean;
  className?: string;
}) {
  const [view, setView] = useState<"chart" | "table">("chart");
  return (
    <section aria-label={title} className={`rounded-md border border-ns-border bg-ns-surface ${className}`}>
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-ns-border px-4 py-2.5">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-wider text-ns-muted">{title}</h2>
          {subtitle && <p className="text-[11px] text-ns-faint">{subtitle}</p>}
        </div>
        <div className="flex items-center gap-3">
          {aside}
          <div role="group" aria-label={`${title} view`} className="flex rounded border border-ns-border text-[11px]">
            {(["chart", "table"] as const).map((v) => (
              <button
                key={v}
                type="button"
                aria-pressed={view === v}
                onClick={() => setView(v)}
                className={`px-2 py-0.5 capitalize ${
                  view === v ? "bg-ns-raised text-ns-text" : "text-ns-faint hover:text-ns-text"
                }`}
              >
                {v}
              </button>
            ))}
          </div>
        </div>
      </header>
      <div className={`p-4 transition-opacity ${dim ? "opacity-60" : ""}`}>
        {view === "chart" ? children : <DataTable columns={columns} rows={rows} rowKey={rowKey} dense maxHeight={320} />}
      </div>
    </section>
  );
}
