"use client";

import { useId, useMemo, useState, type KeyboardEvent, type PointerEvent } from "react";

import { formatTick, linear, nearestIndex, niceTicks, timeTickIndices } from "./scale";
import { useElementWidth } from "./useElementWidth";

export interface TimeSeries {
  key: string;
  label: string;
  /** CSS colour (a series role variable). */
  color: string;
  values: readonly (number | null)[];
}

interface Props {
  /** Timestamps in milliseconds, ascending; one per value. */
  times: readonly number[];
  series: readonly TimeSeries[];
  /** Accessible name of the chart. */
  label: string;
  formatValue: (v: number) => string;
  /** Short tick labels for the y axis (defaults to formatValue). */
  formatAxis?: (v: number) => string;
  height?: number;
  /** Soft ~10% wash under single-series lines. */
  area?: boolean;
}

const MARGIN = { top: 12, right: 16, bottom: 24, left: 64 };

/**
 * Line chart with one y axis, hairline grid, 2px lines, a crosshair that snaps
 * to the nearest timestamp and a tooltip listing every series. Keyboard: focus
 * the plot and use the arrow keys.
 */
export function TimeSeriesChart({
  times,
  series,
  label,
  formatValue,
  formatAxis = formatValue,
  height = 220,
  area = series.length === 1,
}: Props) {
  const [containerRef, width] = useElementWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const clipId = useId();

  const plotW = Math.max(40, width - MARGIN.left - MARGIN.right);
  const plotH = Math.max(40, height - MARGIN.top - MARGIN.bottom);

  const { x, y, ticks, xTicks, t0, t1 } = useMemo(() => {
    let max = 0;
    for (const s of series) for (const v of s.values) if (v !== null && v > max) max = v;
    const yTicks = niceTicks(max);
    const top = yTicks[yTicks.length - 1] ?? 1;
    const first = times[0] ?? 0;
    const last = times[times.length - 1] ?? first + 1;
    return {
      x: linear([first, last === first ? first + 1 : last], [0, plotW]),
      y: linear([0, top], [plotH, 0]),
      ticks: yTicks,
      xTicks: timeTickIndices(times, plotW),
      t0: first,
      t1: last,
    };
  }, [series, times, plotW, plotH]);

  const paths = useMemo(
    () =>
      series.map((s) => {
        let line = "";
        let fill = "";
        let segmentStart: number | null = null;
        let lastX = 0;
        s.values.forEach((v, i) => {
          const t = times[i];
          if (v === null || t === undefined) {
            if (segmentStart !== null && area) fill += `L${lastX},${plotH}L${segmentStart},${plotH}Z`;
            segmentStart = null;
            return;
          }
          const px = x(t);
          const py = y(v);
          if (segmentStart === null) {
            line += `M${px},${py}`;
            if (area) fill += `M${px},${plotH}L${px},${py}`;
            segmentStart = px;
          } else {
            line += `L${px},${py}`;
            if (area) fill += `L${px},${py}`;
          }
          lastX = px;
        });
        if (segmentStart !== null && area) fill += `L${lastX},${plotH}L${segmentStart},${plotH}Z`;
        return { key: s.key, color: s.color, line, fill };
      }),
    [series, times, x, y, area, plotH],
  );

  if (times.length === 0) {
    return <p className="py-8 text-center text-sm text-ns-faint">No data points in this range.</p>;
  }

  const onPointerMove = (e: PointerEvent<SVGRectElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left;
    const t = t0 + (px / Math.max(1, rect.width)) * (t1 - t0);
    setHover(nearestIndex(times, t));
  };

  const onKeyDown = (e: KeyboardEvent<SVGRectElement>) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight" && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const last = times.length - 1;
    setHover((h) => {
      if (e.key === "Home") return 0;
      if (e.key === "End") return last;
      const cur = h ?? last;
      return Math.max(0, Math.min(last, cur + (e.key === "ArrowLeft" ? -1 : 1)));
    });
  };

  const hoverT = hover !== null ? times[hover] : undefined;
  const hoverX = hoverT !== undefined ? x(hoverT) : null;
  const span = t1 - t0;

  // Selective direct label: the latest value of a single series, at the line end.
  const single = series.length === 1 ? series[0] : undefined;
  let endLabel: { x: number; y: number; text: string } | null = null;
  if (single) {
    for (let i = single.values.length - 1; i >= 0; i -= 1) {
      const v = single.values[i];
      const t = times[i];
      if (v !== null && v !== undefined && t !== undefined) {
        endLabel = { x: x(t), y: y(v), text: formatValue(v) };
        break;
      }
    }
  }

  const tooltipLeft = hoverX !== null ? MARGIN.left + hoverX : 0;
  const tooltipOnLeft = hoverX !== null && hoverX > plotW * 0.6;

  return (
    <div ref={containerRef} className="relative w-full select-none">
      {series.length >= 2 && (
        <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ns-muted" aria-label="Legend">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span aria-hidden="true" className="inline-block h-0.5 w-3 rounded" style={{ background: s.color }} />
              {s.label}
            </li>
          ))}
        </ul>
      )}
      <svg width={width} height={height} role="img" aria-label={label} className="block overflow-visible">
        <defs>
          <clipPath id={clipId}>
            <rect x={0} y={-4} width={plotW} height={plotH + 8} />
          </clipPath>
        </defs>
        <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
          {ticks.map((t) => (
            <g key={t}>
              <line
                x1={0}
                x2={plotW}
                y1={y(t)}
                y2={y(t)}
                stroke={t === 0 ? "var(--color-ns-axis)" : "var(--color-ns-grid)"}
                strokeWidth={1}
                shapeRendering="crispEdges"
              />
              <text
                x={-8}
                y={y(t)}
                dy="0.32em"
                textAnchor="end"
                className="fill-ns-faint font-mono text-[10px]"
              >
                {formatAxis(t)}
              </text>
            </g>
          ))}
          {xTicks.map((i) => {
            const t = times[i];
            if (t === undefined) return null;
            return (
              <text
                key={i}
                x={x(t)}
                y={plotH + 16}
                textAnchor={i === 0 ? "start" : i === times.length - 1 ? "end" : "middle"}
                className="fill-ns-faint font-mono text-[10px]"
              >
                {formatTick(t, span)}
              </text>
            );
          })}
          <g clipPath={`url(#${clipId})`}>
            {paths.map((p) =>
              area && p.fill ? <path key={`${p.key}-fill`} d={p.fill} fill={p.color} fillOpacity={0.1} /> : null,
            )}
            {paths.map((p) => (
              <path
                key={p.key}
                d={p.line}
                fill="none"
                stroke={p.color}
                strokeWidth={2}
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            ))}
          </g>
          {endLabel && hover === null && (
            <g>
              <circle cx={endLabel.x} cy={endLabel.y} r={4} fill={single?.color} stroke="var(--color-ns-surface)" strokeWidth={2} />
              <text
                x={Math.min(endLabel.x, plotW) - 8}
                y={endLabel.y - 10}
                textAnchor="end"
                className="fill-ns-text font-mono text-[11px]"
              >
                {endLabel.text}
              </text>
            </g>
          )}
          {hoverX !== null && hover !== null && (
            <g pointerEvents="none">
              <line x1={hoverX} x2={hoverX} y1={0} y2={plotH} stroke="var(--color-ns-muted)" strokeWidth={1} />
              {series.map((s) => {
                const v = s.values[hover];
                if (v === null || v === undefined) return null;
                return (
                  <circle
                    key={s.key}
                    cx={hoverX}
                    cy={y(v)}
                    r={4}
                    fill={s.color}
                    stroke="var(--color-ns-surface)"
                    strokeWidth={2}
                  />
                );
              })}
            </g>
          )}
          <rect
            x={0}
            y={0}
            width={plotW}
            height={plotH}
            fill="transparent"
            tabIndex={0}
            aria-label={`${label}: use the arrow keys to read values`}
            onPointerMove={onPointerMove}
            onPointerLeave={() => setHover(null)}
            onFocus={() => setHover((h) => h ?? times.length - 1)}
            onBlur={() => setHover(null)}
            onKeyDown={onKeyDown}
            className="outline-none"
          />
        </g>
      </svg>
      {hover !== null && hoverT !== undefined && (
        <div
          role="tooltip"
          className="pointer-events-none absolute top-2 z-10 min-w-36 rounded border border-ns-border-strong bg-ns-raised px-2.5 py-2 text-xs shadow-lg"
          style={
            tooltipOnLeft
              ? { right: width - tooltipLeft + 12 }
              : { left: tooltipLeft + 12 }
          }
        >
          <p className="mb-1 font-mono text-[10px] text-ns-faint">{new Date(hoverT).toLocaleString()}</p>
          <ul className="space-y-0.5">
            {series.map((s) => {
              const v = s.values[hover];
              return (
                <li key={s.key} className="flex items-center gap-2">
                  <span aria-hidden="true" className="inline-block h-0.5 w-3 rounded" style={{ background: s.color }} />
                  <span className="font-mono font-semibold text-ns-text">
                    {v === null || v === undefined ? "—" : formatValue(v)}
                  </span>
                  <span className="text-ns-muted">{s.label}</span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
