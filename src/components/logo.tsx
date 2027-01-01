import { cn } from "@/lib/utils";

/** AuditKit mark: an ink inspection box with a highlighter tick. */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true" className={cn("h-7 w-7 shrink-0", className)}>
      <rect width="64" height="64" rx="5" fill="currentColor" />
      <path d="M12 33 27 48 54 15" fill="none" stroke="var(--marker)" strokeWidth="10" />
    </svg>
  );
}

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn("wordmark inline-flex items-center gap-2 text-lg", className)}>
      <LogoMark />
      AuditKit
    </span>
  );
}
