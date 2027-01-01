import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Plus, ArrowRight, X } from "lucide-react";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { toast } from "sonner";


export const Route = createFileRoute("/_authenticated/clients/")({
  head: () => ({ meta: [{ title: "Clients — AuditKit" }] }),
  component: ClientsPage,
});

function ClientsPage() {
  const list = useQuery({
    queryKey: ["clients", "list-full"],
    queryFn: async () => {
      const { data, error } = await supabase
        .from("clients")
        .select("id, name, contact_name, contact_email, created_at")
        .order("created_at", { ascending: false });
      if (error) throw error;
      return data ?? [];
    },
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Clients</h1>
          <p className="text-sm text-muted-foreground">Organizations you audit.</p>
        </div>
        <NewClientDialog />
      </div>

      {list.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : list.data && list.data.length > 0 ? (
        <div className="grid gap-3">
          {list.data.map((c) => (
            <Link key={c.id} to="/clients/$id" params={{ id: c.id }} className="group block">
              <Card className="p-4 flex items-center justify-between hover:border-navy/40 transition-colors">
                <div>
                  <div className="font-medium">{c.name}</div>
                  <div className="text-sm text-muted-foreground">
                    {c.contact_name || "—"}{c.contact_email ? ` · ${c.contact_email}` : ""}
                  </div>
                </div>
                <ArrowRight className="h-4 w-4 text-muted-foreground group-hover:text-navy transition-colors" />
              </Card>
            </Link>
          ))}
        </div>
      ) : (
        <Card className="p-10 text-center">
          <p className="text-sm text-muted-foreground mb-4">No clients yet.</p>
          <NewClientDialog />
        </Card>
      )}
    </div>
  );
}

function NewClientDialog() {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [contactName, setContactName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [websites, setWebsites] = useState<string[]>([""]);
  const [engagement, setEngagement] = useState<"prospect" | "one_time" | "retainer">("prospect");
  const [usesAi, setUsesAi] = useState(false);
  const [hasAgentic, setHasAgentic] = useState(false);
  const [notes, setNotes] = useState("");
  const qc = useQueryClient();

  const create = useMutation({
    mutationFn: async () => {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user) throw new Error("Not signed in");
      const cleaned = websites.map((w) => w.trim()).filter(Boolean);
      const { error } = await supabase.from("clients").insert({
        name,
        contact_name: contactName || null,
        contact_email: contactEmail || null,
        websites: cleaned,
        engagement_type: engagement,
        uses_ai_features: usesAi,
        has_agentic_features: usesAi && hasAgentic,

        notes: notes || null,
        created_by: u.user.id,
      });
      if (error) throw error;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["clients"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      setOpen(false);
      setName(""); setContactName(""); setContactEmail(""); setWebsites([""]); setEngagement("prospect"); setUsesAi(false); setHasAgentic(false); setNotes("");
      toast.success("Client added");
    },
    onError: (e: any) => toast.error(e.message),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button className="bg-navy text-navy-foreground hover:bg-navy/90">
          <Plus className="h-4 w-4 mr-1" /> New client
        </Button>
      </DialogTrigger>
      <DialogContent className="flex max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] flex-col overflow-hidden">
        <DialogHeader className="shrink-0"><DialogTitle>Add client</DialogTitle></DialogHeader>
        <div className="min-h-0 space-y-3 overflow-y-auto overscroll-contain pr-2">
          <Field label="Name" value={name} onChange={setName} required />
          <Field label="Contact name" value={contactName} onChange={setContactName} />
          <Field label="Contact email" value={contactEmail} onChange={setContactEmail} type="email" />
          <WebsitesField websites={websites} setWebsites={setWebsites} />
          <EngagementField value={engagement} onChange={setEngagement} />
          <AiFeaturesField usesAi={usesAi} setUsesAi={setUsesAi} hasAgentic={hasAgentic} setHasAgentic={setHasAgentic} />
          <div className="space-y-1.5">
            <Label>Notes</Label>
            <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
          </div>
        </div>

        <DialogFooter className="shrink-0">
          <Button disabled={!name || create.isPending} onClick={() => create.mutate()} className="bg-navy text-navy-foreground hover:bg-navy/90">
            Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function WebsitesField({ websites, setWebsites }: { websites: string[]; setWebsites: (w: string[]) => void }) {
  const update = (i: number, v: string) => setWebsites(websites.map((w, idx) => (idx === i ? v : w)));
  const add = () => setWebsites([...websites, ""]);
  const remove = (i: number) => setWebsites(websites.length === 1 ? [""] : websites.filter((_, idx) => idx !== i));
  return (
    <div className="space-y-1.5">
      <Label>Websites</Label>
      <div className="space-y-2">
        {websites.map((w, i) => (
          <div key={i} className="flex gap-2">
            <Input type="url" value={w} onChange={(e) => update(i, e.target.value)} placeholder="https://example.com" />
            <Button type="button" variant="ghost" size="icon" onClick={() => remove(i)} aria-label="Remove website">
              <X className="h-4 w-4" />
            </Button>
          </div>
        ))}
      </div>
      <Button type="button" variant="outline" size="sm" onClick={add}>
        <Plus className="h-3.5 w-3.5 mr-1" /> Add website
      </Button>
    </div>
  );
}

export type EngagementValue = "prospect" | "one_time" | "retainer";

export function EngagementField({ value, onChange }: { value: EngagementValue; onChange: (v: EngagementValue) => void }) {
  return (
    <div className="space-y-1.5">
      <Label>Engagement type</Label>
      <Select value={value} onValueChange={(v) => onChange(v as EngagementValue)}>
        <SelectTrigger><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="prospect">Prospect</SelectItem>
          <SelectItem value="one_time">One-time audit</SelectItem>
          <SelectItem value="retainer">Retainer</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );
}

export function AgenticFeaturesField({ value, onChange, nested = false }: { value: boolean; onChange: (v: boolean) => void; nested?: boolean }) {
  return (
    <div className={nested ? "space-y-1.5" : "space-y-1.5 rounded-md border p-3"}>
      <div className="flex items-start justify-between gap-3">
        <Label htmlFor="has-agentic" className="text-sm font-medium leading-snug">
          Does this app give an AI system the ability to take actions on a user's behalf — calling APIs, executing code, accessing files, or operating autonomously across multiple steps without a human approving each one?
        </Label>
        <input
          id="has-agentic"
          type="checkbox"
          checked={value}
          onChange={(e) => onChange(e.target.checked)}
          className="mt-1 h-4 w-4 shrink-0 accent-navy"
        />
      </div>
      <p className="text-xs text-muted-foreground">
        If your AI feature only generates text or answers a single prompt, leave this off.
      </p>
    </div>
  );
}

export function AiFeaturesField({
  usesAi,
  setUsesAi,
  hasAgentic,
  setHasAgentic,
}: {
  usesAi: boolean;
  setUsesAi: (v: boolean) => void;
  hasAgentic: boolean;
  setHasAgentic: (v: boolean) => void;
}) {
  return (
    <div className="space-y-3 rounded-md border p-3">
      <div className="flex items-start justify-between gap-3">
        <Label htmlFor="uses-ai" className="text-sm font-medium leading-snug">
          Does this app rely on a third-party AI provider like Claude or OpenAI for any core feature?
        </Label>
        <input
          id="uses-ai"
          type="checkbox"
          checked={usesAi}
          onChange={(e) => {
            const v = e.target.checked;
            setUsesAi(v);
            if (!v) setHasAgentic(false);
          }}
          className="mt-1 h-4 w-4 shrink-0 accent-navy"
        />
      </div>
      {usesAi && (
        <div className="pl-4 border-l-2 border-muted">
          <AgenticFeaturesField value={hasAgentic} onChange={setHasAgentic} nested />
        </div>
      )}
    </div>
  );
}





function Field({ label, value, onChange, type = "text", required, placeholder }: { label: string; value: string; onChange: (v: string) => void; type?: string; required?: boolean; placeholder?: string }) {
  return (
    <div className="space-y-1.5">
      <Label>{label}{required ? " *" : ""}</Label>
      <Input type={type} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} />
    </div>
  );
}
