"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { useLive } from "@/lib/live";
import { NAV_ITEMS } from "@/lib/navigation";

export function Sidebar() {
  const pathname = usePathname();
  const { capture, recentAlerts } = useLive();

  return (
    <nav aria-label="Main" className="flex w-56 shrink-0 flex-col border-r border-ns-border bg-ns-surface print:hidden">
      <div className="border-b border-ns-border px-4 py-4">
        <p className="flex items-center gap-2 font-mono text-sm font-semibold tracking-tight text-ns-text">
          <span aria-hidden="true" className="inline-block size-2.5 rounded-full border-2 border-ns-accent" />
          NetScope
        </p>
        <p className="mt-0.5 text-[11px] leading-snug text-ns-faint">Understand Your Network.</p>
      </div>
      <ul className="flex-1 space-y-0.5 p-2">
        {NAV_ITEMS.map((item) => {
          const active = item.href === "/" ? pathname === "/" : pathname === item.href || pathname.startsWith(`${item.href}/`);
          let badge: string | null = null;
          if (item.href === "/capture" && capture.active) badge = "Active";
          if (item.href === "/alerts" && recentAlerts.length > 0) badge = `${recentAlerts.length} new`;
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`flex items-center justify-between rounded px-3 py-1.5 text-sm ${
                  active
                    ? "bg-ns-raised text-ns-text shadow-[inset_2px_0_0_var(--color-ns-accent)]"
                    : "text-ns-muted hover:bg-ns-raised hover:text-ns-text"
                }`}
              >
                {item.label}
                {badge && (
                  <span className="rounded border border-ns-border-strong px-1 font-mono text-[10px] text-ns-muted">
                    {badge}
                  </span>
                )}
              </Link>
            </li>
          );
        })}
      </ul>
      <p className="border-t border-ns-border px-4 py-3 text-[11px] text-ns-faint">
        For authorized networks only.
      </p>
    </nav>
  );
}
