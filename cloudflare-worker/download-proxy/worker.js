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
 * can return an HTML virus-scan page instead of file bytes, and links are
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

function isHtmlResponse(response) {
  const contentType = response.headers.get("Content-Type") || "";
  return contentType.split(";", 1)[0].trim().toLowerCase() === "text/html";
}

function extractDriveInterstitial(html) {
  // Drive's large-file page embeds a hidden form whose action is the real
  // download endpoint and whose fields carry a one-time `confirm` token. Mirror
  // the browser: submit that form (GET) to start the bytes flowing instead of
  // reporting the scan page as a failure.
  const formMatch = html.match(/<form[^>]*action="([^"]*)"[^>]*>([\s\S]*?)<\/form>/i);
  if (!formMatch) return null;
  const inner = formMatch[2];
  const params = {};
  const inputRe = /<input[^>]*type=["']?hidden["']?[^>]*>/gi;
  let input;
  while ((input = inputRe.exec(inner))) {
    const tag = input[0];
    const nameMatch = tag.match(/name=["']?([^"'\s>]+)/i);
    const valueMatch = tag.match(/value=["']?([^"'>]*)/i);
    if (nameMatch && valueMatch) params[nameMatch[1]] = valueMatch[1];
  }
  let action = formMatch[1] || "https://drive.usercontent.google.com/download";
  if (!/^https?:\/\//i.test(action)) {
    action = "https://drive.usercontent.google.com" + (action.startsWith("/") ? "" : "/") + action;
  }
  return { action, params };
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

  // One claim per ticket per isolate lifetime. After this, only the backend
  // decides -- and it is idempotent, so even a lost cache entry is harmless.
  // The Cache API key must be an absolute URL string in Workers (a bare
  // "claim:..." key throws), and any cache failure must degrade to asking
  // the backend -- never break the download.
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

  // Retry transient claim failures with backoff: the backend may be asleep
  // (Koyeb free tier), and a single 1.5s pause is far shorter than its boot
  // time -- the claim then fails with download_failed even though the
  // backend answers seconds later. Same schedule the panel downloader uses
  // (2s/4s/8s/16s between attempts). The claim is idempotent, so retrying
  // cannot double-charge. Delays are comma-separated milliseconds,
  // overridable via CLAIM_RETRY_DELAYS (tests set zeroes to stay fast).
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
    // Browsers open several speculative connections and abandon most of them, so
    // an aborted claim is routine, not an outage. Only real failures are logged.
    // A distinct code (claim_unreachable) separates "the Worker could not reach
    // CLAIM_URL at all" (wrong value, bad scheme, backend asleep) from "the
    // backend answered with an error" (download_failed below) -- identical to
    // students, so the code carries the difference.
    const name = lastError instanceof Error ? lastError.name : "";
    if (name !== "AbortError") {
      const message = lastError instanceof Error
        ? lastError.message.split(ticket).join("[ticket]").slice(0, 200)
        : name;
      console.error("claim request failed", name || "unknown error", message);
    }
    return errorResponse("The download could not be started. Please try again.", 502, "claim_unreachable");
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
    if (response.status === 404) {
      // The claim route itself was not found: CLAIM_URL almost certainly
      // points at the wrong host (or carries a path suffix). Name it so the
      // owner fixes the variable instead of debugging the backend.
      return errorResponse("The download could not be started. Please try again.", 502, "claim_not_found");
    }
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
  // Drime is served by the panel downloader: its own Drime API client, disk
  // cache and claim backoff. This Worker is only the front door -- the
  // signed query string is forwarded untouched, and the panel verifies the
  // signature and spends the allowance itself, so there is exactly one
  // claim per download and no Drime logic (or API key) in this Worker.
  if (!env.PANEL_BASE_URL) {
    console.error("PANEL_BASE_URL is not configured; cannot proxy Drime downloads to the panel");
    return withCors(errorResponse("Download service unavailable", 503, "panel_unconfigured"), request, env);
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
    return withCors(errorResponse("The download could not be started. Please try again.", 502, "panel_unreachable"), request, env);
  }
  // Panel responses already carry CORS and cache headers; pass them through
  // untouched so there is exactly one CORS authority per download.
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

    const upstreamUrl = `https://drive.google.com/uc?export=download&id=${fileId}`;
    let upstreamResponse;
    try {
      upstreamResponse = await fetch(upstreamUrl, {
        method: "GET",
        headers: upstreamHeaders,
        redirect: "follow",
      });
    } catch (error) {
      // Do not include the upstream exception, API key, or identifiers in the response.
      console.error(`${source} download fetch failed`, error instanceof Error ? error.name : "unknown error");
      return withCors(errorResponse("The file could not be fetched. Please try again.", 502, "upstream_error"), request, env);
    }

    // Google Drive serves files via an anonymous endpoint. For files it cannot
    // virus-scan in one pass (large books, unusual types) that endpoint returns
    // an HTML "can't scan for viruses" page instead of bytes. Drive's own web UI
    // follows a hidden form on that page (a one-time `confirm` token) to actually
    // start the transfer; we do the same so large files download rather than
    // 502ing permanently. This is the single biggest remaining cause of failed
    // downloads, so handling it is what makes the daily quota a fairness signal
    // instead of a coin-flip on file size.
    if (source === "google" && isHtmlResponse(upstreamResponse)) {
      const html = await upstreamResponse.text();
      const follow = extractDriveInterstitial(html);
      let followUrl;
      let followParams;
      if (follow) {
        followUrl = follow.action;
        followParams = follow.params;
      } else {
        // Older Drive layouts bypass the scan page with confirm=t on the same
        // endpoint. Used only when no follow-able form is present.
        followUrl = `https://drive.google.com/uc?export=download&id=${fileId}`;
        followParams = { confirm: "t" };
      }
      const sep = followUrl.includes("?") ? "&" : "?";
      try {
        const confirmResponse = await fetch(
          `${followUrl}${sep}${new URLSearchParams(followParams).toString()}`,
          {
            method: "GET",
            headers: upstreamHeaders,
            redirect: "follow",
          },
        );
        if (!isHtmlResponse(confirmResponse)) {
          upstreamResponse = confirmResponse;
        }
      } catch (error) {
        console.error("Drive interstitial follow failed", error instanceof Error ? error.name : "unknown error");
        // Keep the HTML response so the 502 below reports the real cause.
      }
    }

    if (isHtmlResponse(upstreamResponse)) {
      // Google serves its virus-scan interstitial as HTML for files it cannot
      // scan in one pass (large books, unusual types). Reporting that as a
      // generic 502 made a permanent, per-file limitation look like a transient
      // outage. Say what it is, so a student gets "use another file" instead of
      // retrying forever.
      return withCors(
        errorResponse(
          "This file is too large for the public download path. Please report it so it can be served directly.",
          502,
          "file_too_large",
        ),
        request,
        env,
      );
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
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      // A thrown exception becomes Cloudflare Error 1101 with no useful body;
      // answer JSON instead so the student (and the owner, in Workers Logs)
      // sees a real, coded error. The message is logged server-side only.
      console.error(
        "google worker error",
        error instanceof Error ? `${error.name}: ${error.message}`.slice(0, 200) : "unknown error",
      );
      return errorResponse("Download service unavailable", 500, "worker_error");
    }
  },
};
