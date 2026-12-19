export type Tone = "ok" | "warn" | "error" | "idle";

const TONE_CLASS: Record<Tone, string> = {
  ok: "bg-ns-ok",
  warn: "bg-ns-warn",
  error: "bg-ns-error",
  idle: "bg-ns-faint",
};

export function StatusDot({ tone, label }: { tone: Tone; label: string }) {
  return (
    <span
      role="img"
      aria-label={label}
      title={label}
      className={`inline-block size-2 shrink-0 rounded-full ${TONE_CLASS[tone]}`}
    />
  );
}
