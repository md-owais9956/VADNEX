import type { ReactNode } from "react";

export function Panel({
  title,
  aside,
  children,
  className = "",
}: {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      aria-label={title}
      className={`rounded-md border border-ns-border bg-ns-surface ${className}`}
    >
      <header className="flex items-center justify-between border-b border-ns-border px-4 py-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-ns-muted">{title}</h2>
        {aside}
      </header>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function KeyValue({ k, v, mono = false }: { k: string; v: ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1 text-sm">
      <dt className="text-ns-muted">{k}</dt>
      <dd className={`text-right text-ns-text ${mono ? "font-mono text-xs" : ""}`}>{v}</dd>
    </div>
  );
}
