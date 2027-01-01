import type { ReactNode } from "react";
import { Logo } from "@/components/logo";

const SHIELD = [
  "Security",
  "Hardening",
  "Infrastructure",
  "Enforcement",
  "Lockdown",
  "Defense",
];

/** Two-part frame for the signed-out pages: SHIELD poster and a plain form. */
export function AuthShell({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col bg-card lg:grid lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
      <div className="@container flex flex-col gap-6 bg-marker px-6 py-6 text-marker-foreground sm:px-10 lg:justify-between lg:py-10">
        <Logo />
        <ul
          aria-label="SHIELD audit areas"
          className="poster flex flex-wrap gap-x-4 text-[1.4rem] leading-[1.2] sm:text-[1.9rem] lg:block lg:text-[12.4cqi] lg:leading-[1.02]"
        >
          {SHIELD.map((word) => (
            <li key={word}>{word}</li>
          ))}
        </ul>
        <p className="hidden max-w-sm text-sm lg:block">
          Security audits by Mike Langhans, Syncopated Dynamics.
        </p>
      </div>
      <main className="flex flex-1 px-6 lg:justify-center py-10 sm:px-10 lg:items-center">
        <div className="w-full max-w-sm">{children}</div>
      </main>
    </div>
  );
}
