// supabase-moa-proxy.ts — Supabase Edge Function (Deno) API Proxy for 모아 (MOA)
//
// Deploy:
//   supabase functions new moa-proxy
//   # Replace supabase/functions/moa-proxy/index.ts with this file
//   supabase secrets set GEMINI_API_KEY="YOUR_KEY" ANTHROPIC_API_KEY="YOUR_KEY" OPENAI_API_KEY="YOUR_KEY"
//   supabase secrets set ALLOWED_ORIGINS="https://dyu776400-sys.github.io,http://localhost:8000"
//   supabase functions deploy moa-proxy
//
// Security Guarantees:
// - Keys live strictly in server Deno.env secrets (never sent to browser storage).
// - Origin allowlist verification (CORS).
// - Bearer JWT / auth header required (set SUPABASE_JWT_REQUIRED=false only for private local testing).
// - Simple per-IP / per-user in-memory rate limit (60 req / min).
// - Strict provider allowlist + payload size cap (256 KB).
// - Zero raw stack traces or secret leaks in responses.
//
// 2026-12 Platform & Runtime Notes:
// - Claude Platform (2026-12-18): API/console TLS certs moving to P-384 (TLS 1.3 required later);
//   MCP tool image-return beta available via `mcp-client-2026-11-21`.
//   Ref: https://platform.claude.com/docs/en/release-notes/overview
// - Deno 2.9.10 (2026-12-22): rejects malformed EC public keys at `importKey` time.
//   Deno Deploy is scheduled to shut down in April 2027 — consider Cloudflare Workers for long-term hosting.
//   Ref: https://github.com/denoland/deno/releases
//   Ref: https://aicassindra.com/blogs/security/deno_2_9_10_ec_public_key_validation.html
//   Ref: https://devopen.io/deno-deploy-shutdown-cloudflare-migration/

const ALLOWED_PROVIDERS = new Set(["gemini", "anthropic", "openai"]);
const MAX_BODY_BYTES = 256 * 1024;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 60;

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function getAllowedOrigins(): string[] {
  const raw = Deno.env.get("ALLOWED_ORIGINS") || "";
  return raw
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function corsHeaders(origin: string | null): HeadersInit {
  const allowList = getAllowedOrigins();
  const normalized = (origin || "").replace(/\/+$/, "");
  const allowed = normalized && allowList.includes(normalized) ? normalized : (allowList[0] || "");
  return {
    "Access-Control-Allow-Origin": allowed || "null",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
    "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8",
  };
}

function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || now > bucket.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }
  if (bucket.count >= RATE_LIMIT_MAX) return false;
  bucket.count += 1;
  return true;
}

function jsonResp(status: number, body: Record<string, unknown>, origin: string | null): Response {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders(origin) });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");

  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  if (req.method !== "POST") {
    return jsonResp(405, { error: "Method not allowed" }, origin);
  }

  // 1. Origin allowlist check
  const allowList = getAllowedOrigins();
  if (allowList.length > 0 && origin) {
    const norm = origin.replace(/\/+$/, "");
    if (!allowList.includes(norm)) {
      return jsonResp(403, { error: "Origin not allowed" }, origin);
    }
  }

  // 2. Bearer auth check (configurable)
  const requireAuth = (Deno.env.get("SUPABASE_JWT_REQUIRED") || "true").toLowerCase() !== "false";
  const authHeader = req.headers.get("authorization") || "";
  if (requireAuth && !/^Bearer\s+\S+/i.test(authHeader)) {
    return jsonResp(401, { error: "Missing Bearer authorization token" }, origin);
  }

  // 3. Per-client rate limit
  const clientIp = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const rateKey = authHeader ? `tok:${authHeader.slice(-16)}` : `ip:${clientIp}`;
  if (!checkRateLimit(rateKey)) {
    return jsonResp(429, { error: "Rate limit exceeded. Try again shortly." }, origin);
  }

  // 4. Size cap & JSON parse
  const rawBody = await req.text();
  if (rawBody.length > MAX_BODY_BYTES) {
    return jsonResp(413, { error: "Payload too large (max 256KB)" }, origin);
  }

  let parsed: { provider?: string; model?: string; payload?: unknown };
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return jsonResp(400, { error: "Invalid JSON body" }, origin);
  }

  const provider = String(parsed.provider || "").trim().toLowerCase();
  if (!ALLOWED_PROVIDERS.has(provider)) {
    return jsonResp(400, { error: "Unsupported provider" }, origin);
  }

  const model = String(parsed.model || "").trim();
  if (!model || !/^[a-zA-Z0-9._:-]{2,80}$/.test(model)) {
    return jsonResp(400, { error: "Invalid model identifier" }, origin);
  }

  try {
    let upstreamResp: Response;
    if (provider === "gemini") {
      const apiKey = Deno.env.get("GEMINI_API_KEY") || "";
      if (!apiKey) return jsonResp(503, { error: "GEMINI_API_KEY not configured on server" }, origin);
      upstreamResp = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": apiKey },
          body: JSON.stringify(parsed.payload ?? {}),
        },
      );
    } else if (provider === "anthropic") {
      const apiKey = Deno.env.get("ANTHROPIC_API_KEY") || "";
      if (!apiKey) return jsonResp(503, { error: "ANTHROPIC_API_KEY not configured on server" }, origin);
      upstreamResp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify(parsed.payload ?? {}),
      });
    } else {
      const apiKey = Deno.env.get("OPENAI_API_KEY") || "";
      if (!apiKey) return jsonResp(503, { error: "OPENAI_API_KEY not configured on server" }, origin);
      upstreamResp = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
        body: JSON.stringify(parsed.payload ?? {}),
      });
    }

    const respText = await upstreamResp.text();
    return new Response(respText, {
      status: upstreamResp.status,
      headers: corsHeaders(origin),
    });
  } catch {
    return jsonResp(502, { error: "Upstream provider request failed" }, origin);
  }
});