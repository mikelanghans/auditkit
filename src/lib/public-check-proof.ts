// Proof that a /check visitor controls the website they want checked.
//
// The visitor publishes a DNS TXT record before anything is fetched. DNS is
// used instead of a file on the site because reading it only contacts public
// DNS resolvers: an unproven visitor can't make this app contact their target.
//
// The published value is a hash of a random secret that stays in the visitor's
// browser. DNS is public, so without that secret someone else could read the
// record and run checks against the same site.

import { resolveTxt } from "./ssrf-guard";

export type OwnershipProof = { recordName: string; recordValue: string };

const CLAIM_RE = /^[0-9a-f]{64}$/;

export function isValidClaim(claim: unknown): claim is string {
  return typeof claim === "string" && CLAIM_RE.test(claim);
}

/** The host a proof covers, including its subdomains. Null when it has no DNS name. */
export function proofScope(hostname: string): string | null {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host.includes(":") || /^[\d.]+$/.test(host)) return null;
  const scope = host.replace(/^www\.(?=[^.]+\.)/, "");
  return scope.includes(".") ? scope : null;
}

export async function expectedProof(scope: string, claim: string): Promise<OwnershipProof> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`auditkit-public-check:${scope}:${claim}`),
  );
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return { recordName: `_auditkit-check.${scope}`, recordValue: `auditkit-check=${hex}` };
}

/** "unavailable" means DNS couldn't be read; callers must treat it as not proven. */
export async function verifyProof(
  proof: OwnershipProof,
): Promise<"verified" | "missing" | "unavailable"> {
  const values = await resolveTxt(proof.recordName);
  if (values === null) return "unavailable";
  return values.some((v) => v.trim() === proof.recordValue) ? "verified" : "missing";
}
