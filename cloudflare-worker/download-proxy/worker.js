/**
 * Study Malawi signed download proxy for Google Drive files ONLY.
 * Drime-sourced bytes are served by the panel downloader; this Worker
 * deliberately 404s /dl/drime/... so the two sources can never blur.
 *
 * Required Worker variables:
 *   DL_SECRET       Same secret used by the backend to sign download URLs.
 *   ALLOWED_ORIGINS Exact HTTPS origins; production uses only
 *                   https://studymw.netlibrary.dpdns.org.
 *
 * Never configure cacheEverything/cacheTtl for these signed downloads. Drive
 * requires service-account auth (GOOGLE_SERVICE_ACCOUNT_JSON), and links are
 * individually signed and short-lived.
 */
const FILE_ID_PATTERN = /^[A-Za-z0-9_-]{1,256}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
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

function decodeBase64Url(value) {
  if (!BASE64URL_PATTERN.test(value)) return null;
  try {
    let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    while (base64.length % 4) base64 += "=";
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    return null;
  }
}

async function verifySignature(secret, source, fileId, expiry, signature, ticket) {
  const signatureBytes = decodeBase64Url(signature);
  if (!secret || !signatureBytes || signatureBytes.byteLength !== 32) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      "HMAC",
      key,
      signatureBytes,
      // The ticket is part of the signed message. It is what authorises the
      // allowance claim, so leaving it out let anyone strip `&ticket=` from the
      // URL and download without ever touching the quota.
      new TextEncoder().encode(`${source}.${fileId}.${expiry}.${ticket}`)
    );
  } catch {
    return false;
  }
}

function contentDispositionName(name, fileId) {
  const source = (name || `${fileId}.pdf`).slice(0, 255);
  const fallback = source
    .replace(/[\r\n\0]/g, "")
    .replace(/[^\w.\-()[\] ]/g, "_")
    .slice(0, 180) || `${fileId}.pdf`;
  const encoded = encodeURIComponent(source).replace(/[!'()*]/g, (character) =>
    `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToDer(pem) {
  const base64 = pem.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// The library folder is restricted to the service account, so downloads use
// the Drive API media endpoint with a service-account access token (RS256
// JWT exchanged at the token endpoint, cached until shortly before expiry).
// The anonymous uc? endpoint only returns HTML pages for restricted files.
let cachedServiceAccountToken = null;

async function serviceAccountToken(env) {
  if (cachedServiceAccountToken && cachedServiceAccountToken.expiresAtMs > Date.now() + 60000) {
    return cachedServiceAccountToken.value;
  }
  const info = JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const unsigned = [
    base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" }))),
    base64UrlEncode(new TextEncoder().encode(JSON.stringify({
      iss: info.client_email,
      scope: "https://www.googleapis.com/auth/drive.readonly",
      aud: "https://oauth2.googleapis.com/token",
      exp: nowSeconds + 3600,
      iat: nowSeconds,
    }))),
  ].join(".");
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToDer(info.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned),
  );
  const assertion = `${unsigned}.${base64UrlEncode(new Uint8Array(signature))}`;
  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString(),
  });
  if (!tokenResponse.ok) throw new Error(`token endpoint answered ${tokenResponse.status}`);
  const body = await tokenResponse.json();
  cachedServiceAccountToken = {
    value: body.access_token,
    expiresAtMs: Date.now() + (body.expires_in || 3600) * 1000,
  };
  return cachedServiceAccountToken.value;
}

/**
 * Spend the allowance for this ticket, exactly once.
 *
 * The proxy is the only party that knows a transfer actually started, so the
 * claim lives here rather than in the browser: browsers open speculative
 * connections and abandon most of them, so charging at ticket time billed
 * students for downloads that never happened. It runs after the upstream
 * fetch has produced real bytes and before any byte is sent to the client,
 * so an upstream failure charges nothing. A repeated claim (resumed range,
 * retry, second connection) is free -- the backend answers `charged: false`.
 *
 * Returns null when the claim is allowed, or an error Response to send instead.
 */
async function claimTicket(env, ticket) {
  if (!env || !env.CLAIM_URL) {
    console.error("CLAIM_URL is not configured; cannot spend a download allowance");
    return errorResponse("Download service unavailable", 503, "service_unavailable");
  }

  // One claim per ticket. Cache key must be an absolute URL in Workers;
  // any cache failure degrades to asking the backend (idempotent).
  const cacheKey = `https://claim-cache.internal/claim/${encodeURIComponent(ticket)}`;
  const cache = globalThis.caches?.default;
  if (cache) {
    let seen = null;
    try {
      seen = await cache.match(cacheKey);
    } catch {
      seen = null;
    }
    if (seen) return null;
  }

  // Retry transient claim failures with backoff (backend may be asleep);
  // claims are idempotent. Delays: CLAIM_RETRY_DELAYS env (ms, csv).
  const retryDelays = (env.CLAIM_RETRY_DELAYS || "2000,4000,8000,16000")
    .split(",")
    .map((part) => Number(part.trim()))
    .filter((n) => Number.isFinite(n) && n >= 0);
  const claimUrl = `${env.CLAIM_URL.replace(/\/$/, "")}/drive/claim/${encodeURIComponent(ticket)}`;
  let response = null;
  let lastError = null;
  for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
    try {
      response = await fetch(claimUrl, {
        method: "POST",
        headers: { Accept: "application/json" },
      });
      lastError = null;
    } catch (error) {
      response = null;
      lastError = error;
    }
    const retryable = lastError !== null
      || response.status === 502 || response.status === 503 || response.status === 504;
    if (!retryable || attempt === retryDelays.length) break;
    await new Promise((resolve) => setTimeout(resolve, retryDelays[attempt]));
  }
  if (lastError) {
    const name = lastError instanceof Error ? lastError.name : "";
    if (name !== "AbortError") {
      console.error("claim request failed", name || "unknown error");
    }
    return errorResponse("The download could not be started. Please try again.", 502, "download_failed");
  }

  if (response.status === 429) {
    // Forward the backend's machine code (limit_reached) and Retry-After so the
    // SPA can show "daily allowance reached" with a real wait, instead of a
    // generic "too many requests". The backend sets X-Error-Code on its 429.
    const headers = {
      "Content-Type": "application/json",
      "Retry-After": response.headers.get("Retry-After") || "3600",
    };
    const errorCode = response.headers.get("X-Error-Code");
    if (errorCode) headers["X-Error-Code"] = errorCode;
    return new Response(
      JSON.stringify({ detail: "Daily download limit reached" }),
      { status: 429, headers },
    );
  }
  if (!response.ok) {
    // 403 means the token was rejected: the ticket was tampered with or expired.
    // That is a client problem, so answer 403 rather than pretending the service
    // is broken with a 502.
    if (response.status === 403) {
      return errorResponse("This download link is no longer valid", 403, "link_invalid");
    }
    console.error(`claim returned ${response.status}`);
    return errorResponse("The download could not be started. Please try again.", 502, "download_failed");
  }

  if (cache) {
    try {
      await cache.put(cacheKey, new Response("1", { headers: { "Cache-Control": "max-age=2592000" } }));
    } catch {
      // Optimisation only; the backend claim already succeeded.
    }
  }
  return null;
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
        new Response(JSON.stringify({ status: "ok", source: "google-worker" }), {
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
    const match = url.pathname.match(/^\/dl\/(google)\/([A-Za-z0-9_-]{1,256})$/);
    if (!match) return withCors(errorResponse("Not found", 404, "not_found"), request, env);

    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }), request, env);
    }
    if (request.method !== "GET") {
      return withCors(errorResponse("Method not allowed", 405, "method_not_allowed"), request, env);
    }

    const source = match[1];
    const fileId = match[2];
    if (!FILE_ID_PATTERN.test(fileId)) {
      return withCors(errorResponse("Invalid file id", 400, "invalid_file_id"), request, env);
    }

    const expiry = url.searchParams.get("exp") || "";
    const signature = url.searchParams.get("sig") || "";
    if (!/^\d{1,12}$/.test(expiry) || !signature) {
      return withCors(errorResponse("Missing or invalid signature", 403, "invalid_signature"), request, env);
    }
    const expirySeconds = Number(expiry);
    if (!Number.isSafeInteger(expirySeconds) || Date.now() / 1000 > expirySeconds) {
      return withCors(errorResponse("Link expired — request a fresh one", 403, "link_expired"), request, env);
    }
    if (!env.DL_SECRET) {
      console.error("Download proxy signing secret is not configured");
      return withCors(errorResponse("Download service unavailable", 503, "service_unavailable"), request, env);
    }
    if (!env.GOOGLE_SERVICE_ACCOUNT_JSON) {
      console.error("Google service account is not configured");
      return withCors(errorResponse("Download service unavailable", 503, "service_unavailable"), request, env);
    }
    const ticket = url.searchParams.get("ticket") || "";
    if (!ticket) {
      return withCors(errorResponse("Missing download ticket", 403, "missing_ticket"), request, env);
    }
    if (!(await verifySignature(env.DL_SECRET, source, fileId, expiry, signature, ticket))) {
      return withCors(errorResponse("Invalid signature", 403, "invalid_signature"), request, env);
    }

    // The claim runs only after the upstream has answered with real bytes
    // (below). Claiming before the fetch charged the allowance even when the
    // fetch then failed — upstream outage, HTML scan page, bad status — so a
    // student paid for a download that never existed. Fetching first costs
    // nothing: no body is sent to the client until the claim has passed.
    const upstreamHeaders = new Headers();
    const range = request.headers.get("Range");
    if (range) upstreamHeaders.set("Range", range);

    let upstreamResponse;
    try {
      const accessToken = await serviceAccountToken(env);
      upstreamHeaders.set("Authorization", `Bearer ${accessToken}`);
      upstreamResponse = await fetch(
        `https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`,
        { method: "GET", headers: upstreamHeaders, redirect: "follow" },
      );
    } catch (error) {
      console.error(`${source} download fetch failed`, error instanceof Error ? error.name : "unknown error");
      return withCors(errorResponse("The file could not be fetched. Please try again.", 502, "upstream_error"), request, env);
    }

    if (upstreamResponse.status !== 200 && upstreamResponse.status !== 206) {
      return withCors(errorResponse("Upstream error fetching file", 502, "upstream_error"), request, env);
    }

    // Upstream has real bytes: now spend the allowance. A refused claim
    // discards this response unread — no bytes reach the client uncharged.
    const claimFailure = await claimTicket(env, ticket);
    if (claimFailure) return withCors(claimFailure, request, env);

    const headers = noStoreHeaders(upstreamResponse.headers);
    headers.set("Content-Disposition", contentDispositionName(url.searchParams.get("name"), fileId));
    headers.delete("Set-Cookie");

    // Preserve 206 and the upstream Content-Range/Accept-Ranges headers so
    // clients can resume interrupted downloads.
    return withCors(new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers,
    }), request, env);
}

export default {
  fetch: handleRequest,
};
