import Link from "next/link";

export default function NotFound() {
  return (
    <div className="py-16">
      <h1 className="text-lg font-semibold">Page not found</h1>
      <p className="mt-1 text-sm text-ns-muted">This section does not exist or is not available in this build.</p>
      <Link href="/" className="mt-4 inline-block text-sm text-ns-accent hover:underline">
        Back to Overview
      </Link>
    </div>
  );
}
