import { describe, expect, it } from "vitest";

import { ColorRegistry, OTHER_COLOR, SERIES_COLORS } from "./palette";
import { nearestIndex, niceTicks, timeTickIndices } from "./scale";

describe("chart scales", () => {
  it("produces round ticks from zero", () => {
    expect(niceTicks(7300)).toEqual([0, 2000, 4000, 6000, 8000]);
    expect(niceTicks(1)).toEqual([0, 0.5, 1]);
    expect(niceTicks(0)).toEqual([0, 1]);
  });

  it("finds the nearest timestamp", () => {
    expect(nearestIndex([0, 10, 20, 30], 14)).toBe(1);
    expect(nearestIndex([0, 10, 20, 30], 16)).toBe(2);
    expect(nearestIndex([0, 10, 20, 30], 99)).toBe(3);
    expect(nearestIndex([], 5)).toBe(-1);
  });

  it("thins time ticks to fit the width", () => {
    const times = Array.from({ length: 120 }, (_, i) => i);
    const ticks = timeTickIndices(times, 450);
    expect(ticks.length).toBeLessThanOrEqual(5);
    expect(ticks[0]).toBe(0);
  });
});

describe("ColorRegistry", () => {
  it("keeps an entity's colour regardless of later ranking", () => {
    const reg = new ColorRegistry();
    reg.register(["DNS", "TLS"]);
    expect(reg.color("TLS")).toBe(SERIES_COLORS[1]);
    reg.register(["TLS", "DNS", "HTTP"]);
    expect(reg.color("DNS")).toBe(SERIES_COLORS[0]);
    expect(reg.color("HTTP")).toBe(SERIES_COLORS[2]);
  });

  it("never cycles hues past the eighth slot", () => {
    const reg = new ColorRegistry();
    for (let i = 0; i < 8; i += 1) reg.color(`p${i}`);
    expect(reg.color("ninth")).toBe(OTHER_COLOR);
  });
});
