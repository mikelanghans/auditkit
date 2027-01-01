import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { passwordResetClient } from "@/lib/password-reset-client";
import { AuthShell } from "@/components/auth-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { toast } from "sonner";

export const Route = createFileRoute("/auth")({
  ssr: false,
  head: () => ({ meta: [{ title: "Sign in | AuditKit" }] }),
  component: AuthPage,
});

function AuthPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [loading, setLoading] = useState(false);
  const [resetSent, setResetSent] = useState(false);

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      if (data.session) navigate({ to: "/dashboard", replace: true });
    });
  }, [navigate]);

  async function signIn(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    const { error } = await supabase.auth.signInWithPassword({ email, password });
    setLoading(false);
    if (error) return toast.error(error.message);
    navigate({ to: "/dashboard", replace: true });
  }

  async function forgotPassword() {
    if (!email) return toast.error("Enter your email above first.");
    setLoading(true);
    const { error } = await passwordResetClient.auth.resetPasswordForEmail(email, {
      redirectTo: `${window.location.origin}/reset-password`,
    });
    setLoading(false);
    if (error) return toast.error(error.message);
    setResetSent(true);
    setPassword("");
    toast.success("Password reset email sent. Check your inbox.");
  }

  async function signUp(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    const { error } = await supabase.auth.signUp({
      email,
      password,
      options: {
        emailRedirectTo: window.location.origin,
        data: { full_name: fullName },
      },
    });
    setLoading(false);
    if (error) {
      // The database refuses accounts that aren't on the owner allowlist.
      if (/database error/i.test(error.message)) return toast.error("Sign-ups are closed.");
      return toast.error(error.message);
    }
    toast.success("Account created. You're signed in.");
    navigate({ to: "/dashboard", replace: true });
  }

  return (
    <AuthShell>
          <Tabs defaultValue="signin">
            <h1 className="sr-only">AuditKit account</h1>
            <TabsList className="w-full justify-start">
              <TabsTrigger value="signin">Sign in</TabsTrigger>
              <TabsTrigger value="signup">Sign up</TabsTrigger>
            </TabsList>
            <TabsContent value="signin">
              <form onSubmit={signIn} className="space-y-4 mt-4">
                <Field id="email1" label="Email" type="email" value={email} onChange={setEmail} />
                {!resetSent && (
                  <>
                    <Field
                      id="pw1"
                      label="Password"
                      type="password"
                      value={password}
                      onChange={setPassword}
                    />
                    <Button
                      type="submit"
                      disabled={loading}
                      className="w-full bg-navy text-navy-foreground hover:bg-navy/90"
                    >
                      {loading ? "Signing in…" : "Sign in"}
                    </Button>
                  </>
                )}
                {resetSent && (
                  <div className="rounded-md border bg-muted p-3 text-sm text-muted-foreground">
                    Password reset email sent. Open the link in that email to choose a new password.
                  </div>
                )}
                <button
                  type="button"
                  onClick={forgotPassword}
                  className="text-sm text-muted-foreground hover:text-foreground underline underline-offset-2"
                >
                  {resetSent ? "Send reset email again" : "Forgot password?"}
                </button>
              </form>
            </TabsContent>
            <TabsContent value="signup">
              <form onSubmit={signUp} className="space-y-4 mt-4">
                <Field id="name2" label="Full name" value={fullName} onChange={setFullName} />
                <Field id="email2" label="Email" type="email" value={email} onChange={setEmail} />
                <Field
                  id="pw2"
                  label="Password"
                  type="password"
                  value={password}
                  onChange={setPassword}
                />
                <Button
                  type="submit"
                  disabled={loading}
                  className="w-full bg-navy text-navy-foreground hover:bg-navy/90"
                >
                  {loading ? "Creating…" : "Create account"}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
    </AuthShell>
  );
}

function Field({
  id,
  label,
  value,
  onChange,
  type = "text",
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: string;
}) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        required
      />
    </div>
  );
}
