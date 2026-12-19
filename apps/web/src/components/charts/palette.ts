/**
 * Categorical slots, in fixed order (see globals.css). Colours are referenced
 * through CSS variables so the chart body is written against roles.
 */
export const SERIES_COLORS = [
  "var(--color-ns-series-1)",
  "var(--color-ns-series-2)",
  "var(--color-ns-series-3)",
  "var(--color-ns-series-4)",
  "var(--color-ns-series-5)",
  "var(--color-ns-series-6)",
  "var(--color-ns-series-7)",
  "var(--color-ns-series-8)",
] as const;

export const OTHER_COLOR = "var(--color-ns-series-other)";

/**
 * Colour follows the entity, not its rank: a name keeps the slot it was first
 * given for the lifetime of the page, so filtering or re-ranking never repaints
 * a protocol. Names past the eighth slot get the neutral "Other" colour.
 */
export class ColorRegistry {
  private readonly slots = new Map<string, number>();

  color(name: string): string {
    let slot = this.slots.get(name);
    if (slot === undefined) {
      if (this.slots.size >= SERIES_COLORS.length) return OTHER_COLOR;
      slot = this.slots.size;
      this.slots.set(name, slot);
    }
    return SERIES_COLORS[slot] ?? OTHER_COLOR;
  }

  /** Reserves slots in a stable order (e.g. most traffic first on first load). */
  register(names: readonly string[]): void {
    for (const name of names) this.color(name);
  }
}

/** One registry for protocol names across the whole dashboard. */
export const protocolColors = new ColorRegistry();
