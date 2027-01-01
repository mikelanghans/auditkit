import "./lib/error-capture";

import { consumeLastCapturedError } from "./lib/error-capture";
import { renderErrorPage } from "./lib/error-page";

type ServerEntry = {
  fetch: (request: Request, env: unknown, ctx: unknown) => Promise<Response> | Response;
};

let serverEntryPromise: Promise<ServerEntry> | undefined;

async function getServerEntry(): Promise<ServerEntry> {
  if (!serverEntryPromise) {
    serverEntryPromise = import("@tanstack/react-start/server-entry").then(
      (m) => (m.default ?? m) as ServerEntry,
    );
  }
  return serverEntryPromise;
}

// Content Security Policy applied to every response. Tuned for this app:
// - Supabase (REST + realtime over wss) for data/auth
// - No third-party script, frame or API origins: none are loaded. Add one
//   only when a feature actually loads it (e.g. Stripe when payments ship).
// - 'unsafe-inline' on script-src for TanStack Start's inline hydration
//   scripts. Removing it needs per-request nonces.
// - 'unsafe-inline' on style-src because Tailwind/shadcn inject runtime styles
// - data:/blob: on img-src for generated previews and inline icons
const SUPABASE_HTTP = "https://*.supabase.co";
const SUPABASE_WS = "wss://*.supabase.co";
// The configured backend may live on another domain, so allow that exact host.
const BACKEND_ORIGINS = (() => {
  try {
    const { host } = new URL(import.meta.env["VITE_SUPABASE_URL"]);
    return ` https://${host} wss://${host}`;
  } catch {
    return "";
  }
})();
const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob: https:",
  `connect-src 'self' ${SUPABASE_HTTP} ${SUPABASE_WS}${BACKEND_ORIGINS}`,
  "frame-src 'none'",
  "form-action 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'self'",
].join("; ");

function withSecurityHeaders(response: Response): Response {
  // Headers on a fetched Response can be immutable; clone into a fresh init.
  const headers = new Headers(response.headers);
  if (!headers.has("content-security-policy")) {
    headers.set("Content-Security-Policy", CSP_HEADER);
  }
  if (!headers.has("x-content-type-options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  if (!headers.has("referrer-policy")) {
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  }
  if (!headers.has("strict-transport-security")) {
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  if (!headers.has("x-frame-options")) {
    headers.set("X-Frame-Options", "SAMEORIGIN");
  }
  if (!headers.has("permissions-policy")) {
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// h3 swallows in-handler throws into a normal 500 Response with body
// {"unhandled":true,"message":"HTTPError"} — try/catch alone never fires for those.
async function normalizeCatastrophicSsrResponse(response: Response): Promise<Response> {
  if (response.status < 500) return response;
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return response;

  const body = await response.clone().text();
  if (!body.includes('"unhandled":true') || !body.includes('"message":"HTTPError"')) {
    return response;
  }

  console.error(consumeLastCapturedError() ?? new Error(`h3 swallowed SSR error: ${body}`));
  return new Response(renderErrorPage(), {
    status: 500,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

// Cloudflare passes variables and secrets as the `env` binding object. Most of
// the app reads configuration from process.env, which Workers only partly
// populates, so copy string bindings across on each request. Nitro also keeps
// the current bindings on globalThis.__env__. No-op in local dev.
function exposeBindingsToProcessEnv(env: unknown) {
  const source = (env && typeof env === "object" ? env : (globalThis as any).__env__) as
    | Record<string, unknown>
    | undefined;
  if (!source || typeof process === "undefined" || !process.env) return;
  for (const [key, value] of Object.entries(source)) {
    if (typeof value === "string" && process.env[key] !== value) process.env[key] = value;
  }
}

export default {
  async fetch(request: Request, env: unknown, ctx: unknown) {
    exposeBindingsToProcessEnv(env);
    try {
      const handler = await getServerEntry();
      const response = await handler.fetch(request, env, ctx);
      const normalized = await normalizeCatastrophicSsrResponse(response);
      return withSecurityHeaders(normalized);
    } catch (error) {
      console.error(error);
      return withSecurityHeaders(
        new Response(renderErrorPage(), {
          status: 500,
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
      );
    }
  },
};
