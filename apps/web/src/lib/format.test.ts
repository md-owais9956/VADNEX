import { describe, expect, it } from "vitest";

import {
  formatBitRate,
  formatBytes,
  formatCompact,
  formatDuration,
  formatHostPort,
  formatNumber,
  formatPercent,
  formatRelative,
} from "./format";

describe("format helpers", () => {
  it("render missing values as a dash, never as zero", () => {
    for (const f of [formatNumber, formatCompact, formatBytes, formatBitRate, formatPercent, formatDuration]) {
      expect(f(null)).toBe("—");
      expect(f(undefined)).toBe("—");
      expect(f(Number.NaN)).toBe("—");
    }
    expect(formatHostPort(null, 80)).toBe("—");
  });

  it("formats sizes, rates and counts", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.50 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.00 MiB");
    expect(formatBitRate(100)).toBe("800 bit/s");
    expect(formatBitRate(125)).toBe("1.00 kbit/s");
    expect(formatBitRate(125_000)).toBe("1.00 Mbit/s");
    expect(formatCompact(950)).toBe("950");
    expect(formatCompact(12_345)).toBe("12.3k");
    expect(formatCompact(4_560_000)).toBe("4.56M");
    expect(formatNumber(1234567)).toBe("1,234,567");
    expect(formatPercent(0.1234)).toBe("12.3%");
  });

  it("formats durations and relative times", () => {
    expect(formatDuration(0.25)).toBe("250 ms");
    expect(formatDuration(42)).toBe("42 s");
    expect(formatDuration(125)).toBe("2 min 5 s");
    expect(formatDuration(7260)).toBe("2 h 1 min");
    const now = new Date("2026-12-12T10:00:00Z");
    expect(formatRelative("2026-12-12T09:59:30Z", now)).toBe("30 s ago");
    expect(formatRelative("2026-12-12T07:00:00Z", now)).toBe("3 h ago");
  });

  it("brackets IPv6 addresses with ports", () => {
    expect(formatHostPort("10.0.0.5", 443)).toBe("10.0.0.5:443");
    expect(formatHostPort("2001:db8::1", 443)).toBe("[2001:db8::1]:443");
    expect(formatHostPort("10.0.0.5", null)).toBe("10.0.0.5");
  });
});
