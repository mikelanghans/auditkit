import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Menu } from "lucide-react";
import { supabase } from "@/integrations/supabase/client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";
import { RunningTimerChip } from "@/components/time-tracker";

export function AppShell({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const path = useRouterState({ select: (s) => s.location.pathname });

  const pendingCount = useQuery({
    queryKey: ["threat-feed-pending-count"],
    queryFn: async () => {
      const { count } = await supabase
        .from("threat_feed_items")
        .select("*", { count: "exact", head: true })
        .eq("status", "pending_review");
      return count ?? 0;
    },
    refetchInterval: 60_000,
  });

  async function signOut() {
    await qc.cancelQueries();
    qc.clear();
    await supabase.auth.signOut();
    navigate({ to: "/auth", replace: true });
  }

  const nav = [
    { to: "/dashboard", label: "Dashboard" },
    { to: "/progress", label: "Fix Progress" },
    { to: "/fix-tracker", label: "Fix Tracker" },
    { to: "/clients", label: "Clients" },
    { to: "/threat-feed", label: "Threat Feed" },
    { to: "/leads", label: "Leads" },
  ] as const;

  const pending = pendingCount.data ?? 0;

  return (
    <div className="min-h-screen bg-background print:min-h-0 print:bg-transparent">
      <header className="border-b bg-card print:hidden">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-5 sm:px-6">
          <Link to="/dashboard" aria-label="AuditKit dashboard">
            <Logo />
          </Link>
          <div className="flex items-center gap-1">
            <nav className="hidden items-center gap-1 lg:flex">
              {nav.map((n) => (
                <Link
                  key={n.to}
                  to={n.to}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-sm font-medium",
                    path.startsWith(n.to)
                      ? "bg-marker text-marker-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {n.label}
                  {n.to === "/threat-feed" && <PendingCount n={pending} />}
                </Link>
              ))}
            </nav>
            <RunningTimerChip />
            <Button variant="ghost" size="sm" onClick={signOut} className="ml-2 hidden text-sm lg:inline-flex">
              Sign out
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" className="text-sm lg:hidden">
                  <Menu /> Menu
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                {nav.map((n) => (
                  <DropdownMenuItem key={n.to} asChild>
                    <Link
                      to={n.to}
                      className={cn("py-2.5 text-base", path.startsWith(n.to) && "bg-marker text-marker-foreground")}
                    >
                      {n.label}
                      {n.to === "/threat-feed" && <PendingCount n={pending} />}
                    </Link>
                  </DropdownMenuItem>
                ))}
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={signOut} className="py-2.5 text-base">
                  Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-5 py-8 sm:px-6 sm:py-10 print:max-w-none print:p-0">{children}</main>
    </div>
  );
}

function PendingCount({ n }: { n: number }) {
  if (n === 0) return null;
  return (
    <span
      aria-label={`${n} to review`}
      className="inline-flex h-5 min-w-5 items-center justify-center rounded-sm bg-status-fail px-1 text-xs font-semibold tabular-nums text-primary-foreground"
    >
      {n}
    </span>
  );
}
