import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { BarList } from "./BarList";
import { TimeSeriesChart } from "./TimeSeriesChart";

const times = [0, 1000, 2000, 3000];

describe("TimeSeriesChart", () => {
  it("draws one path per series, a legend only for 2+ series, and labels the latest value", () => {
    const { container, rerender } = render(
      <TimeSeriesChart
        times={times}
        series={[{ key: "a", label: "A", color: "red", values: [1, 2, null, 4] }]}
        label="Single"
        formatValue={(v) => `${v} u`}
        formatAxis={(v) => `${v}`}
      />,
    );
    expect(screen.getByRole("img", { name: "Single" })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Legend" })).toBeNull();
    expect(screen.getByText("4 u")).toBeInTheDocument();
    // null splits the line into two segments
    const line = container.querySelector('path[stroke="red"]')!;
    expect((line.getAttribute("d")!.match(/M/g) ?? []).length).toBe(2);

    rerender(
      <TimeSeriesChart
        times={times}
        series={[
          { key: "a", label: "A", color: "red", values: [1, 2, 3, 4] },
          { key: "b", label: "B", color: "blue", values: [4, 3, 2, 1] },
        ]}
        label="Multi"
        formatValue={(v) => `${v} u`}
      />,
    );
    expect(screen.getByRole("list", { name: "Legend" })).toHaveTextContent("AB");
  });

  it("shows a tooltip with every series on keyboard focus and arrow keys", () => {
    render(
      <TimeSeriesChart
        times={times}
        series={[
          { key: "a", label: "Alpha", color: "red", values: [1, 2, 3, 4] },
          { key: "b", label: "Beta", color: "blue", values: [10, 20, 30, 40] },
        ]}
        label="Multi"
        formatValue={(v) => `${v} u`}
      />,
    );
    const plot = screen.getByLabelText(/use the arrow keys/);
    fireEvent.focus(plot);
    expect(screen.getByRole("tooltip")).toHaveTextContent("4 uAlpha40 uBeta");
    fireEvent.keyDown(plot, { key: "ArrowLeft" });
    expect(screen.getByRole("tooltip")).toHaveTextContent("3 uAlpha30 uBeta");
    fireEvent.blur(plot);
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("says so when there is no data instead of drawing an empty frame", () => {
    render(<TimeSeriesChart times={[]} series={[]} label="Empty" formatValue={String} />);
    expect(screen.getByText("No data points in this range.")).toBeInTheDocument();
  });
});

describe("BarList", () => {
  it("scales bars to the largest value and shows values at the tip", () => {
    render(
      <BarList
        label="Bars"
        formatValue={(v) => `${v}`}
        items={[
          { key: "a", label: "TLS", value: 200, detail: "2 packets" },
          { key: "b", label: "DNS", value: 50 },
        ]}
      />,
    );
    const rows = screen.getAllByRole("listitem");
    expect(rows[0]).toHaveAccessibleName("TLS: 200, 2 packets");
    const bars = document.querySelectorAll<HTMLElement>('[aria-hidden="true"][style*="width"]');
    expect(bars[0]?.style.width).toBe("100%");
    expect(bars[1]?.style.width).toBe("25%");
    fireEvent.focus(rows[0]!);
    expect(screen.getByRole("tooltip")).toHaveTextContent("TLS · 2 packets");
  });
});
