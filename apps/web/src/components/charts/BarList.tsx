"use client";

import { useState } from "react";

import { SERIES_COLORS } from "./palette";

export interface BarItem {
  key: string;
  label: string;
  value: number;
  /** Optional colour (identity); defaults to slot 1 for a single series. */
  color?: string;
  /** Extra details shown in the hover/focus readout. */
  detail?: string;
}

/**
 * Ranked horizontal bars: one baseline, 8px bars with a 4px rounded data end,
 * the value at the tip. Hover or focus a row for its details.
 */
export function BarList({
  items,
  formatValue,
  label,
  emptyText = "Nothing recorded.",
}: {
  items: readonly BarItem[];
  formatValue: (v: number) => string;
  label: string;
  emptyText?: string;
}) {
  const [active, setActive] = useState<string | null>(null);
  if (items.length === 0) return <p className="py-4 text-sm text-ns-faint">{emptyText}</p>;
  const max = Math.max(...items.map((i) => i.value), 1);

  return (
    <ul aria-label={label} className="space-y-2">
      {items.map((item) => {
        const pct = Math.max(0, (item.value / max) * 100);
        const isActive = active === item.key;
        return (
          <li
            key={item.key}
            tabIndex={0}
            aria-label={`${item.label}: ${formatValue(item.value)}${item.detail ? `, ${item.detail}` : ""}`}
            onPointerEnter={() => setActive(item.key)}
            onPointerLeave={() => setActive(null)}
            onFocus={() => setActive(item.key)}
            onBlur={() => setActive(null)}
            className="group relative grid grid-cols-[minmax(6rem,11rem)_1fr] items-center gap-3 rounded px-1 py-0.5 outline-none hover:bg-ns-raised focus-visible:bg-ns-raised"
          >
            <span className="truncate font-mono text-xs text-ns-muted" title={item.label}>
              {item.label}
            </span>
            <span className="flex min-w-0 items-center gap-2">
              <span className="relative h-2 min-w-0 flex-1">
                <span
                  aria-hidden="true"
                  className="absolute inset-y-0 left-0 rounded-r transition-[filter] group-hover:brightness-125"
                  style={{
                    width: `${pct}%`,
                    minWidth: item.value > 0 ? 2 : 0,
                    background: item.color ?? SERIES_COLORS[0],
                  }}
                />
              </span>
              <span className="w-20 shrink-0 text-right font-mono text-xs text-ns-text">{formatValue(item.value)}</span>
            </span>
            {isActive && item.detail && (
              <span
                role="tooltip"
                className="pointer-events-none absolute right-24 -top-7 z-10 whitespace-nowrap rounded border border-ns-border-strong bg-ns-raised px-2 py-1 text-[11px] text-ns-muted shadow-lg"
              >
                <span className="font-semibold text-ns-text">{item.label}</span> · {item.detail}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
