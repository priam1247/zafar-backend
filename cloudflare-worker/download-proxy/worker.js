/**
 * Study Malawi signed download proxy for Drime files.
 *
 * Drime bytes are served by the panel downloader; this Worker forwards
 * signed /dl/drime/... URLs to the panel untouched (path, signed query
 * and Range header intact). The panel verifies the signature, spends
 * the allowance claim, and serves or caches the bytes itself, so this
 * Worker deliberately does neither.
 *
 * Required Worker variables:
 *   PANEL_BASE_URL  Origin of the panel downloader that serves Drime files.
 *   ALLOWED_ORIGINS Exact HTTPS origins; production uses only
 *                   https://studymw.netlibrary.dpdns.org.
 *
 * Never configure cacheEverything/cacheTtl for these signed downloads:
 * links are individually signed and short-lived.
 */
const ALLOWED_METHODS = "GET, OPTIONS";
const ALLOWED_HEADERS = "Range";
const EXPOSED_HEADERS = "Accept-Ranges, Content-Range, Content-Length";

function noStoreHeaders(extra = {}) {
  const headers = new Headers(extra);
  headers.set("Cache-Control", "no-store, private");
  headers.set("CDN-Cache-Control", "no-store");
  headers.set("Cloudflare-CDN-Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  return headers;
}

function errorResponse(message, status, code) {
  // Structured body so the SPA's extractErrorMessage (which reads `detail`)
  // can surface the real reason instead of a generic fallback, and an
  // X-Error-Code header so the client can branch on a stable machine code.
  const safeCode = code || "error";
  const body = JSON.stringify({ detail: message, code: safeCode });
  const headers = noStoreHeaders();
  headers.set("Content-Type", "application/json");
  if (code) headers.set("X-Error-Code", code);
  return new Response(body, { status, headers });
}

function allowedOrigins(env) {
  return ((env && env.ALLOWED_ORIGINS) || "")
    .split(",")
    .map((value) => value.trim())
    .filter((value) => {
      if (!value) return false;
      try {
        const parsed = new URL(value);
        return parsed.protocol === "https:" && parsed.origin === value;
      } catch {
        return false;
      }
    });
}

function addVaryOrigin(headers) {
  const values = (headers.get("Vary") || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  if (!values.some((value) => value.toLowerCase() === "origin")) values.push("Origin");
  headers.set("Vary", values.join(", "));
}

function withCors(response, request, env) {
  const headers = noStoreHeaders(response.headers);
  addVaryOrigin(headers);

  const origin = request.headers.get("Origin");
  if (origin && allowedOrigins(env).includes(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", ALLOWED_METHODS);
    headers.set("Access-Control-Allow-Headers", ALLOWED_HEADERS);
    headers.set("Access-Control-Expose-Headers", EXPOSED_HEADERS);
    headers.set("Access-Control-Max-Age", "86400");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function proxyDrime(request, env, url) {
  // Drime is served by the panel (verifies sig, claims, caches, calls the
  // Drime API). Forward the signed URL untouched; the panel does the rest.
  if (!env.PANEL_BASE_URL) {
    console.error("PANEL_BASE_URL is not configured; cannot proxy Drime downloads to the panel");
    return withCors(errorResponse("Download service unavailable", 503, "service_unavailable"), request, env);
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
    return withCors(errorResponse("Method not allowed", 405, "method_not_allowed"), request, env);
  }
  const target = `${env.PANEL_BASE_URL.replace(/\/$/, "")}${url.pathname}${url.search}`;
  const headers = new Headers();
  for (const name of ["Range", "If-Range", "Origin"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  let panelResponse;
  try {
    panelResponse = await fetch(target, { method: request.method, headers, redirect: "manual" });
  } catch (error) {
    console.error("panel proxy fetch failed", error instanceof Error ? error.name : "unknown error");
    return withCors(errorResponse("The download could not be started. Please try again.", 502, "upstream_error"), request, env);
  }
  // Pass the panel response through untouched (it sets its own CORS).
  return new Response(panelResponse.body, {
    status: panelResponse.status,
    statusText: panelResponse.statusText,
    headers: panelResponse.headers,
  });
}

async function handleRequest(request, env) {
  env = env || {};
  const url = new URL(request.url);
  if (url.pathname === "/") {
    return withCors(
      new Response(JSON.stringify({ status: "ok", source: "download-proxy" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
      request,
      env,
    );
  }
  const drimeMatch = url.pathname.match(/^\/dl\/(drime)\/([A-Za-z0-9_-]{1,256})$/);
  if (drimeMatch) {
    return proxyDrime(request, env, url);
  }
  return withCors(errorResponse("Not found", 404, "not_found"), request, env);
}

export default {
  fetch: handleRequest,
};
