import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger, DialogFooter } from "@/components/ui/dialog";
import { Plus, ExternalLink, ArrowUpDown } from "lucide-react";
import { toast } from "sonner";
import { formatDistanceToNow } from "date-fns";
import { computeSecurityScore, failuresBySeverity, gradeTone } from "@/lib/security-score";
import { cn } from "@/lib/utils";
import { BUILT_WITH_OPTIONS, type BuiltWith } from "@/lib/built-with";

export const Route = createFileRoute("/_authenticated/dashboard")({
  head: () => ({ meta: [{ title: "Dashboard | AuditKit" }] }),
  component: Dashboard,
});

type EngagementType = "prospect" | "one_time" | "retainer";

const ENGAGEMENT_LABEL: Record<EngagementType, string> = {
  prospect: "Prospect",
  one_time: "One-time audit",
  retainer: "Retainer",
};

type SortKey = "score_asc" | "last_scan_desc" | "name_asc";
type Filter = "all" | "retainer" | "one_time";

function Dashboard() {
  const [sort, setSort] = useState<SortKey>("score_asc");
  const [filter, setFilter] = useState<Filter>("all");

  const clients = useQuery({
    queryKey: ["dashboard", "clients"],
    queryFn: async () => {
      const { data, error } = await supabase
        .from("clients")
        .select("id, name, websites, engagement_type, created_at")
        .order("name");
      if (error) throw error;
      return data ?? [];
    },
  });

  const audits = useQuery({
    queryKey: ["dashboard", "audits"],
    queryFn: async () => {
      const { data, error } = await supabase
        .from("audits")
        .select("id, client_id, status, started_at, completed_at, website_url")
        .order("started_at", { ascending: false });
      if (error) throw error;
      return data ?? [];
    },
  });

  const items = useQuery({
    queryKey: ["dashboard", "checklist-items"],
    queryFn: async () => {
      const { data, error } = await supabase
        .from("checklist_items")
        .select("id, severity")
        .eq("is_active", true);
      if (error) throw error;
      return data ?? [];
    },
  });

  const findings = useQuery({
    queryKey: ["dashboard", "findings"],
    queryFn: async () => {
      const { data, error } = await supabase
        .from("audit_findings")
        .select("audit_id, checklist_item_id, status");
      if (error) throw error;
      return data ?? [];
    },
  });

  // Latest audit per client *and website*. Each website is scored on its own
  // audits only; a client with several sites gets one row per site.
  const latestAuditBySite = useMemo(() => {
    const m = new Map<string, any>();
    for (const a of audits.data ?? []) {
      const key = `${a.client_id}|${siteKey(a.website_url)}`;
      const prev = m.get(key);
      if (!prev || new Date(a.started_at).getTime() > new Date(prev.started_at).getTime()) m.set(key, a);
    }
    return m;
  }, [audits.data]);

  const findingsByAudit = useMemo(() => {
    const m = new Map<string, Map<string, string>>();
    for (const f of findings.data ?? []) {
      let inner = m.get(f.audit_id);
      if (!inner) { inner = new Map(); m.set(f.audit_id, inner); }
      if (f.status) inner.set(f.checklist_item_id, f.status);
    }
    return m;
  }, [findings.data]);

  const rows = useMemo(() => {
    const itemList = (items.data ?? []) as { id: string; severity: string | null }[];
    const out: any[] = [];
    for (const c of (clients.data ?? []) as any[]) {
      // The client's websites, plus any site an audit was run against that has
      // since been removed from the client, so no audit becomes unreachable.
      const sites: { key: string; url: string | null }[] = [];
      const seen = new Set<string>();
      const add = (url: string | null | undefined) => {
        const key = siteKey(url);
        if (seen.has(key)) return;
        seen.add(key);
        sites.push({ key, url: url ?? null });
      };
      for (const w of (c.websites ?? []) as string[]) add(w);
      for (const a of audits.data ?? []) if (a.client_id === c.id) add(a.website_url);
      if (sites.length === 0) sites.push({ key: "", url: null });

      for (const site of sites) {
        const latest = latestAuditBySite.get(`${c.id}|${site.key}`);
        const statusMap = latest ? findingsByAudit.get(latest.id) ?? new Map() : new Map();
        const score = computeSecurityScore(itemList, statusMap as Map<string, any>);
        const risk = latest ? failuresBySeverity(itemList, statusMap as Map<string, any>) : { critical: 0, high: 0, medium: 0, low: 0 };
        const lastScanAt: string | null = latest?.completed_at ?? latest?.started_at ?? null;
        out.push({ client: c, site: site.url, siteKey: site.key, latest, score, risk, lastScanAt });
      }
    }
    return out;
  }, [clients.data, audits.data, items.data, latestAuditBySite, findingsByAudit]);

  const filtered = useMemo(() => {
    const f = filter === "all" ? rows : rows.filter((r) => r.client.engagement_type === filter);
    const sorted = [...f].sort((a, b) => {
      if (sort === "name_asc") return a.client.name.localeCompare(b.client.name);
      if (sort === "last_scan_desc") {
        const at = a.lastScanAt ? new Date(a.lastScanAt).getTime() : 0;
        const bt = b.lastScanAt ? new Date(b.lastScanAt).getTime() : 0;
        return bt - at;
      }
      // score_asc: worst first; nulls last
      const as = a.score.score ?? 101;
      const bs = b.score.score ?? 101;
      return as - bs;
    });
    return sorted;
  }, [rows, filter, sort]);

  const activeAuditCount = (audits.data ?? []).filter((a: any) => a.status !== "completed").length;
  const totalCritical = rows.reduce((s, r) => s + r.risk.critical, 0);

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="text-sm text-muted-foreground">Security posture across all clients.</p>
        </div>
        <NewAuditDialog />
      </div>

      <dl className="grid grid-cols-3 divide-x rounded-lg border bg-card">
        <Stat label="Total clients" value={clients.data?.length ?? 0} />
        <Stat label="Active audits" value={activeAuditCount} />
        <Stat label="Open critical findings" value={totalCritical} danger={totalCritical > 0} />
      </dl>

      <section className="space-y-3">
        <div className="flex items-center justify-between flex-wrap gap-3">
          <h2 className="text-lg font-semibold">Clients &amp; websites</h2>
          <div className="flex items-center gap-2 flex-wrap">
            <ToggleGroup type="single" value={filter} onValueChange={(v) => v && setFilter(v as Filter)} className="flex-wrap">
              <ToggleGroupItem value="all" className="text-xs">All</ToggleGroupItem>
              <ToggleGroupItem value="retainer" className="text-xs">Retainer</ToggleGroupItem>
              <ToggleGroupItem value="one_time" className="text-xs">One-time</ToggleGroupItem>
            </ToggleGroup>
            <Select value={sort} onValueChange={(v) => setSort(v as SortKey)}>
              <SelectTrigger className="w-[200px] text-sm">
                <ArrowUpDown className="h-3.5 w-3.5 mr-1.5 text-muted-foreground" />
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="score_asc">Worst score first</SelectItem>
                <SelectItem value="last_scan_desc">Most recent scan</SelectItem>
                <SelectItem value="name_asc">Name (A–Z)</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        {clients.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : filtered.length === 0 ? (
          <Card className="p-8 text-center text-sm text-muted-foreground">No clients match this filter.</Card>
        ) : (
          <Card className="divide-y overflow-hidden">
            <div className={cn(ROW_GRID, "hidden bg-muted/60 py-2 text-xs text-muted-foreground md:grid")} aria-hidden="true">
              <span>Client</span><span>Last scan</span><span>Score</span><span>Open findings</span><span />
            </div>
            {filtered.map((r) => (
              <ClientRow key={`${r.client.id}|${r.siteKey}`} row={r} />
            ))}
          </Card>
        )}
      </section>
    </div>
  );
}

/** Compare websites by host and path, ignoring scheme, "www.", case and trailing slash. */
function siteKey(url: string | null | undefined): string {
  if (!url) return "";
  const raw = url.trim();
  try {
    const u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
    return `${u.hostname.toLowerCase().replace(/^www\./, "")}${u.pathname.replace(/\/+$/, "")}`;
  } catch {
    return raw.toLowerCase().replace(/\/+$/, "");
  }
}

const ROW_GRID =
  "grid grid-cols-3 gap-x-4 gap-y-3 px-5 py-4 md:grid-cols-[minmax(0,2.4fr)_minmax(0,1fr)_5rem_minmax(0,1fr)_7.5rem] md:items-center";

const SCORE_TONE: Record<string, string> = {
  pass: "text-status-pass",
  warn: "text-status-warn",
  fail: "text-status-fail",
  muted: "text-muted-foreground",
};

function ClientRow({ row }: { row: any }) {
  const { client, site, latest, score, risk, lastScanAt } = row;
  const primaryUrl: string | null = site;
  const engagement = (client.engagement_type ?? "prospect") as EngagementType;
  return (
    <div className={ROW_GRID}>
      <div className="col-span-3 min-w-0 md:col-span-1">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <Link to="/clients/$id" params={{ id: client.id }} className="font-semibold hover:underline">
            {client.name}
          </Link>
          <span className="text-xs text-muted-foreground">{ENGAGEMENT_LABEL[engagement]}</span>
        </div>
        <div className="mt-0.5 text-sm text-muted-foreground">
          {primaryUrl ? (
            <a href={primaryUrl} target="_blank" rel="noreferrer" className="inline-flex max-w-full items-center gap-1 hover:text-foreground">
              <span className="truncate">{primaryUrl.replace(/^https?:\/\//i, "").replace(/\/$/, "")}</span>
              <ExternalLink className="h-3 w-3 shrink-0" />
            </a>
          ) : <span>No website set</span>}
        </div>
      </div>

      <div className="text-sm">
        <div className="text-xs text-muted-foreground md:sr-only">Last scan</div>
        {lastScanAt ? formatDistanceToNow(new Date(lastScanAt), { addSuffix: true }) : <span className="text-muted-foreground">Never</span>}
      </div>

      <div>
        <div className="text-xs text-muted-foreground md:sr-only">Security score</div>
        <div className={cn("flex items-baseline gap-1.5", SCORE_TONE[gradeTone(score.grade)])}>
          <span className="text-2xl font-bold leading-none tabular-nums">{score.score ?? "–"}</span>
          {score.score !== null && <span className="text-sm font-semibold">{score.grade}</span>}
        </div>
      </div>

      <div className="text-sm">
        <div className="text-xs text-muted-foreground md:sr-only">Open findings</div>
        {risk.critical === 0 && risk.high === 0 ? (
          <span className="text-muted-foreground">{latest ? "None serious" : "–"}</span>
        ) : (
          <>
            {risk.critical > 0 && <div className="font-semibold text-sev-critical">{risk.critical} critical</div>}
            {risk.high > 0 && <div className="font-semibold text-sev-high">{risk.high} high</div>}
          </>
        )}
      </div>

      <div className="col-span-3 md:col-span-1 md:justify-self-end">
        {latest ? (
          <Button asChild size="sm" variant="outline">
            <Link to="/audits/$id" params={{ id: latest.id }} aria-label={`View audit for ${primaryUrl ?? client.name}`}>
              View audit
            </Link>
          </Button>
        ) : (
          <Button asChild size="sm" variant="ghost">
            <Link to="/clients/$id" params={{ id: client.id }}>No audit yet</Link>
          </Button>
        )}
      </div>
    </div>
  );
}

function Stat({ label, value, danger = false }: { label: string; value: number; danger?: boolean }) {
  return (
    <div className="flex flex-col-reverse justify-end gap-1 p-4 sm:p-5">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className={cn("page-title tabular-nums", danger && "text-status-fail")}>{value}</dd>
    </div>
  );
}

export function NewAuditDialog({ inline = false }: { inline?: boolean }) {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [clientId, setClientId] = useState("");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [builtWith, setBuiltWith] = useState<BuiltWith | "">("");
  const qc = useQueryClient();
  const navigate = useNavigate();

  const clients = useQuery({
    queryKey: ["clients", "list-with-websites"],
    queryFn: async () => {
      const { data, error } = await supabase.from("clients").select("id, name, websites").order("name");
      if (error) throw error;
      return data ?? [];
    },
    enabled: open,
  });

  const selectedClient = clients.data?.find((c) => c.id === clientId);
  const websiteOptions = selectedClient?.websites ?? [];

  const create = useMutation({
    mutationFn: async () => {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user) throw new Error("Not signed in");
      const { data, error } = await supabase
        .from("audits")
        .insert({
          title,
          client_id: clientId,
          created_by: u.user.id,
          status: "in_progress",
          website_url: websiteUrl || null,
          built_with: builtWith || null,
        } as any)
        .select("id")
        .single();
      if (error) throw error;
      return data;
    },
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ["audits"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      setOpen(false);
      setTitle("");
      setClientId("");
      setWebsiteUrl("");
      setBuiltWith("");
      toast.success("Audit created");
      navigate({ to: "/audits/$id", params: { id: d.id } });
    },
    onError: (e: any) => toast.error(e.message),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        {inline ? (
          <button className="text-navy underline-offset-2 hover:underline">Create one</button>
        ) : (
          <Button className="bg-navy text-navy-foreground hover:bg-navy/90">
            <Plus className="h-4 w-4 mr-1" /> New audit
          </Button>
        )}
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Start a new audit</DialogTitle>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label>Client</Label>
            <Select value={clientId} onValueChange={(v) => { setClientId(v); setWebsiteUrl(""); }}>
              <SelectTrigger><SelectValue placeholder={clients.data?.length ? "Select a client" : "No clients yet. Create one first"} /></SelectTrigger>
              <SelectContent>
                {clients.data?.map((c) => (
                  <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {clientId && (
            <div className="space-y-1.5">
              <Label>Website</Label>
              {websiteOptions.length > 0 ? (
                <Select value={websiteUrl} onValueChange={setWebsiteUrl}>
                  <SelectTrigger><SelectValue placeholder="Select a website" /></SelectTrigger>
                  <SelectContent>
                    {websiteOptions.map((w) => (
                      <SelectItem key={w} value={w}>{w}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <p className="text-xs text-muted-foreground">This client has no websites configured. Add one on the client first.</p>
              )}
            </div>
          )}
          <div className="space-y-1.5">
            <Label>Audit title</Label>
            <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Q2 2026 Security Review" />
          </div>
          <div className="space-y-1.5">
            <Label>Built with <span className="text-muted-foreground font-normal">(optional)</span></Label>
            <Select value={builtWith} onValueChange={(v) => setBuiltWith(v as BuiltWith)}>
              <SelectTrigger><SelectValue placeholder="Which tool built this app?" /></SelectTrigger>
              <SelectContent>
                {BUILT_WITH_OPTIONS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">Tailors remediation prompts and helps track patterns across audits.</p>
          </div>
        </div>
        <DialogFooter>
          <Button
            onClick={() => create.mutate()}
            disabled={!title || !clientId || !websiteUrl || create.isPending}
            className="bg-navy text-navy-foreground hover:bg-navy/90"
          >
            Start audit
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
