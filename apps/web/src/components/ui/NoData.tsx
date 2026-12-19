import Link from "next/link";

/** Honest empty state: no capture data means no charts and no placeholder numbers. */
export function NoData({ what = "data" }: { what?: string }) {
  return (
    <div className="rounded-md border border-dashed border-ns-border-strong px-6 py-10 text-center">
      <p className="text-sm text-ns-text">No capture {what} yet.</p>
      <p className="mt-1 text-sm text-ns-muted">
        Start a live capture or import a .pcap / .pcapng file on the{" "}
        <Link href="/capture" className="text-ns-accent hover:underline">
          Capture
        </Link>{" "}
        page.
      </p>
    </div>
  );
}
