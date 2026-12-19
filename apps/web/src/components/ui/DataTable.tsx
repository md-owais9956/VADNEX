import type { ReactNode } from "react";

export interface Column<Row> {
  key: string;
  header: string;
  cell: (row: Row) => ReactNode;
  align?: "left" | "right";
  mono?: boolean;
  className?: string;
}

/** Plain, accessible table with sticky header and tabular figures. */
export function DataTable<Row>({
  columns,
  rows,
  rowKey,
  dense = false,
  maxHeight,
  onRowClick,
  selectedKey,
  empty = "No rows.",
  caption,
}: {
  columns: Column<Row>[];
  rows: readonly Row[];
  rowKey: (row: Row, index: number) => string | number;
  dense?: boolean;
  maxHeight?: number;
  onRowClick?: (row: Row) => void;
  selectedKey?: string | number | null;
  empty?: ReactNode;
  caption?: string;
}) {
  const pad = dense ? "px-2 py-1" : "px-3 py-1.5";
  return (
    <div className="overflow-auto" style={maxHeight ? { maxHeight } : undefined}>
      <table className="w-full border-collapse text-xs">
        {caption && <caption className="sr-only">{caption}</caption>}
        <thead className="sticky top-0 z-[1] bg-ns-surface">
          <tr className="border-b border-ns-border">
            {columns.map((c) => (
              <th
                key={c.key}
                scope="col"
                className={`${pad} whitespace-nowrap font-medium text-ns-faint ${
                  c.align === "right" ? "text-right" : "text-left"
                }`}
              >
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="px-3 py-6 text-center text-sm text-ns-faint">
                {empty}
              </td>
            </tr>
          )}
          {rows.map((row, i) => {
            const key = rowKey(row, i);
            const selected = selectedKey !== undefined && selectedKey === key;
            return (
              <tr
                key={key}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={
                  onRowClick
                    ? (e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onRowClick(row);
                        }
                      }
                    : undefined
                }
                tabIndex={onRowClick ? 0 : undefined}
                aria-selected={onRowClick ? selected : undefined}
                className={`border-b border-ns-border/60 ${onRowClick ? "cursor-pointer hover:bg-ns-raised" : ""} ${
                  selected ? "bg-ns-raised shadow-[inset_2px_0_0_var(--color-ns-accent)]" : ""
                }`}
              >
                {columns.map((c) => (
                  <td
                    key={c.key}
                    className={`${pad} ${c.align === "right" ? "text-right" : "text-left"} ${
                      c.mono ? "font-mono" : ""
                    } ${c.className ?? "text-ns-text"}`}
                  >
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
