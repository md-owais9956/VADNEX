/** Small scale helpers for the hand-written SVG charts (no chart library). */

/** "Nice" upper bound and evenly spaced ticks from 0, e.g. 0/2k/4k/6k/8k. */
export function niceTicks(max: number, count = 4): number[] {
  if (!Number.isFinite(max) || max <= 0) return [0, 1];
  const rough = max / count;
  const magnitude = 10 ** Math.floor(Math.log10(rough));
  const residual = rough / magnitude;
  const step = (residual > 5 ? 10 : residual > 2 ? 5 : residual > 1 ? 2 : 1) * magnitude;
  const top = Math.ceil(max / step) * step;
  const ticks: number[] = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(Number(v.toPrecision(12)));
  return ticks;
}

export function linear(domain: [number, number], range: [number, number]): (v: number) => number {
  const [d0, d1] = domain;
  const [r0, r1] = range;
  const span = d1 - d0 || 1;
  return (v) => r0 + ((v - d0) / span) * (r1 - r0);
}

/** Index of the value in a sorted array nearest to x. */
export function nearestIndex(sorted: readonly number[], x: number): number {
  if (sorted.length === 0) return -1;
  let lo = 0;
  let hi = sorted.length - 1;
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if ((sorted[mid] ?? 0) < x) lo = mid;
    else hi = mid;
  }
  const a = sorted[lo] ?? 0;
  const b = sorted[hi] ?? 0;
  return Math.abs(x - a) <= Math.abs(b - x) ? lo : hi;
}

/** Evenly spaced time tick positions (indices into times) that fit the width. */
export function timeTickIndices(times: readonly number[], width: number, minSpacing = 90): number[] {
  const n = times.length;
  if (n === 0) return [];
  const maxTicks = Math.max(2, Math.floor(width / minSpacing));
  if (n <= maxTicks) return times.map((_, i) => i);
  const step = Math.ceil((n - 1) / (maxTicks - 1));
  const out: number[] = [];
  for (let i = 0; i < n; i += step) out.push(i);
  return out;
}

/** Axis label for a timestamp: HH:MM:SS for spans under a day, else MM-DD HH:MM. */
export function formatTick(ms: number, spanMs: number): string {
  const d = new Date(ms);
  const pad = (v: number) => String(v).padStart(2, "0");
  if (spanMs < 86_400_000) {
    return spanMs < 600_000
      ? `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
      : `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
