import Link from "next/link";

import { Panel } from "@/components/ui/Panel";

/**
 * Shown instead of traffic widgets until a capture session exists. NetScope
 * never renders placeholder numbers: no data means no charts.
 */
export function CaptureEmptyState() {
  return (
    <Panel title="Traffic">
      <div className="flex flex-col items-start gap-3 py-6">
        <p className="text-sm text-ns-text">No capture data has been collected.</p>
        <p className="max-w-2xl text-sm text-ns-muted">
          Traffic statistics, protocol distribution, devices and alerts appear here once a capture session has run.
          Start a live capture on an interface (needs Npcap or libpcap) or import a .pcap / .pcapng file.
        </p>
        <Link
          href="/capture"
          className="rounded border border-ns-accent bg-ns-accent/15 px-3 py-1 text-xs font-medium text-ns-text hover:bg-ns-accent/25"
        >
          Go to Capture
        </Link>
      </div>
    </Panel>
  );
}
