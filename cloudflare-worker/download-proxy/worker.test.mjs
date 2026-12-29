import { readFile } from "node:fs/promises";
import { webcrypto } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";

// Exercise the actual module with the Worker runtime globals/fetch stubbed.
if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", { value: webcrypto });
const source = await readFile(new URL("./worker.js", import.meta.url), "utf8");
const workerModule = await import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);
const worker = workerModule.default;
const testOrigin = "https://library.example.test";
// Real RSA keypair so service-account JWT signing exercises the real WebCrypto path.
const testKeyPair = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, hash: "SHA-256", publicExponent: new Uint8Array([1, 0, 1]) },
  true, ["sign", "verify"],
);
const testKeyDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", testKeyPair.privateKey));
let testKeyBinary = "";
for (const byte of testKeyDer) testKeyBinary += String.fromCharCode(byte);
const testPrivateKeyPem =
  `-----BEGIN PRIVATE KEY-----\n${btoa(testKeyBinary).match(/.{1,64}/g).join("\n")}\n-----END PRIVATE KEY-----\n`;

const env = {
  ALLOWED_ORIGINS: testOrigin,
  DL_SECRET: "unit-test-signing-secret",
  CLAIM_URL: "https://api.example.test",
  CLAIM_RETRY_DELAYS: "0,0,0,0",
  PANEL_BASE_URL: "https://panel.example.test",
  GOOGLE_SERVICE_ACCOUNT_JSON: JSON.stringify({ client_email: "test@project.iam.gserviceaccount.com", private_key: testPrivateKeyPem }),
};

let tokenCalls = 0;
function tokenResponse() {
  tokenCalls += 1;
  return new Response(
    JSON.stringify({ access_token: "test-token", expires_in: 3600 }),
    { status: 200, headers: { "Content-Type": "application/json" } }
  );
}

function stubFetch(upstream) {
  return async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 200 });
    return upstream(url, options);
  };
}

const TEST_TICKET = "tok-default";

async function signedRequest(source = "google", headers = {}, ticket = TEST_TICKET) {
  const fileId = "drive-file-123";
  const exp = String(Math.floor(Date.now() / 1000) + 60);
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env.DL_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  // The ticket is inside the signed message; the proxy refuses a URL whose
  // ticket is missing or was tampered with.
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(`${source}.${fileId}.${exp}.${ticket}`)
  );
  const sig = Buffer.from(signature).toString("base64url");
  return new Request(
    `https://worker.example.test/dl/${source}/${fileId}`
      + `?exp=${exp}&sig=${sig}&name=paper.pdf&ticket=${encodeURIComponent(ticket)}`,
    { headers: { Origin: testOrigin, ...headers } }
  );
}

test("only the new production domain receives CORS permission", async () => {
  const workerEnv = { ...env, ALLOWED_ORIGINS: "https://studymw.netlibrary.dpdns.org" };
  const newDomainRequest = new Request("https://worker.example.test/missing", {
    headers: { Origin: "https://studymw.netlibrary.dpdns.org" },
  });
  const allowed = await worker.fetch(newDomainRequest, workerEnv);
  assert.equal(allowed.status, 404);
  assert.equal(allowed.headers.get("Access-Control-Allow-Origin"), "https://studymw.netlibrary.dpdns.org");

  const oldDomainRequest = new Request("https://worker.example.test/missing", {
    headers: { Origin: "https://library.zafarh.dpdns.org" },
  });
  const denied = await worker.fetch(oldDomainRequest, workerEnv);
  assert.equal(denied.headers.get("Access-Control-Allow-Origin"), null);
});

test("media download uses a cached service-account token", async () => {
  const originalFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, options) => {
    seen.push({ url: String(url), options });
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 200 });
    return new Response("%PDF-media", {
      status: 206,
      headers: { "Content-Range": "bytes 0-9/100", "Content-Type": "application/pdf" },
    });
  };
  try {
    const first = await worker.fetch(await signedRequest("google", { Range: "bytes=0-9" }), env);
    assert.equal(first.status, 206);
    assert.equal(await first.text(), "%PDF-media");
    const mediaCalls = seen.filter((s) => s.url.includes("drive/v3/files/"));
    assert.equal(mediaCalls.length, 1);
    assert.ok(mediaCalls[0].url.endsWith("?alt=media"));
    assert.equal(mediaCalls[0].options.headers.get("Authorization"), "Bearer test-token");
    assert.equal(mediaCalls[0].options.headers.get("Range"), "bytes=0-9");
    const tokenCall = seen.find((s) => s.url.includes("oauth2.googleapis.com/token"));
    assert.ok(tokenCall, "first download exchanges the service-account JWT");
    const assertion = new URLSearchParams(tokenCall.options.body).get("assertion");
    const payload = JSON.parse(Buffer.from(assertion.split(".")[1], "base64url").toString());
    assert.equal(payload.iss, "test@project.iam.gserviceaccount.com");
    assert.match(payload.scope, /drive\.readonly/);
    const tokenCallsBefore = tokenCalls;
    const second = await worker.fetch(await signedRequest("google", {}, "tok-second"), env);
    assert.equal(second.status, 206);
    assert.equal(tokenCalls, tokenCallsBefore, "second download reuses the cached token");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Drime paths proxy to the panel with path, signed query and Range intact", async () => {
  const originalFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    seen.push({ url: String(url), options });
    return new Response("%PDF-panel-bytes", {
      status: 206,
      headers: {
        "Content-Range": "bytes 0-15/100",
        "Content-Type": "application/pdf",
        "Access-Control-Allow-Origin": testOrigin,
      },
    });
  };
  try {
    const response = await worker.fetch(
      new Request(
        "https://worker.example.test/dl/drime/abc123XYZ?exp=9999999999&sig=deadbeef&name=paper.pdf&ticket=tok123",
        { headers: { Range: "bytes=0-15", Origin: testOrigin } }
      ),
      env
    );
    assert.equal(response.status, 206);
    assert.equal(response.headers.get("Content-Range"), "bytes 0-15/100");
    assert.equal(await response.text(), "%PDF-panel-bytes");
    assert.equal(seen.length, 1);
    assert.equal(
      seen[0].url,
      "https://panel.example.test/dl/drime/abc123XYZ?exp=9999999999&sig=deadbeef&name=paper.pdf&ticket=tok123"
    );
    assert.equal(seen[0].options.headers.get("Range"), "bytes=0-15");
    assert.equal(seen[0].options.headers.get("Origin"), testOrigin);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("the Drime proxy never claims at the backend - the panel claims", async () => {
  const originalFetch = globalThis.fetch;
  let claimCalls = 0;
  globalThis.fetch = async (url) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) claimCalls += 1;
    return new Response("%PDF-panel-bytes", { status: 200 });
  };
  try {
    const response = await worker.fetch(
      new Request("https://worker.example.test/dl/drime/abc123XYZ?exp=9999999999&sig=deadbeef&ticket=tok123"),
      env
    );
    assert.equal(response.status, 200);
    assert.equal(claimCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Drime proxy without PANEL_BASE_URL is a coded 503, not a crash", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/dl/drime/abc123XYZ?exp=1&sig=x&ticket=y"),
    { ...env, PANEL_BASE_URL: "" }
  );
  assert.equal(response.status, 503);
  assert.match(await response.text(), /service_unavailable/);
});

test("an unreachable panel is a coded 502 upstream_error", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new TypeError("fetch failed"); };
  try {
    const response = await worker.fetch(
      new Request("https://worker.example.test/dl/drime/abc123XYZ?exp=1&sig=x&ticket=y"),
      env
    );
    assert.equal(response.status, 502);
    assert.match(await response.text(), /upstream_error/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Range is forwarded and 206 response headers/body pass through", async () => {
  const originalFetch = globalThis.fetch;
  let upstreamRange;
  globalThis.fetch = stubFetch(async (_url, options) => {
    upstreamRange = options.headers.get("Range");
    return new Response("partial bytes", {
      status: 206,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Range": "bytes 0-12/100",
        "Accept-Ranges": "bytes",
      },
    });
  });
  try {
    const response = await worker.fetch(await signedRequest("google", { Range: "bytes=0-12" }), env);
    assert.equal(upstreamRange, "bytes=0-12");
    assert.equal(response.status, 206);
    assert.equal(response.headers.get("Content-Range"), "bytes 0-12/100");
    assert.equal(response.headers.get("Cache-Control"), "no-store, private");
    assert.equal(response.headers.get("Access-Control-Expose-Headers"), "Accept-Ranges, Content-Range, Content-Length");
    assert.equal(await response.text(), "partial bytes");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

async function signedRequestWithTicket(ticket, env2 = env) {
  const fileId = "drive-file-123";
  const exp = String(Math.floor(Date.now() / 1000) + 60);
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env2.DL_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(`google.${fileId}.${exp}.${ticket}`)
  );
  const sig = Buffer.from(signature).toString("base64url");
  return new Request(
    `https://worker.example.test/dl/google/${fileId}?exp=${exp}&sig=${sig}&name=paper.pdf&ticket=${ticket}`,
    { headers: { Origin: testOrigin, Range: "bytes=0-1023" } }
  );
}

test("the allowance is spent by the proxy, on the first byte range", async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    calls.push({ url: String(url), method: options?.method });
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 200 });
    return new Response("pdf-bytes", { status: 206, headers: { "Content-Type": "application/pdf" } });
  };
  try {
    const workerEnv = { ...env, CLAIM_URL: "https://api.example.test" };
    const response = await worker.fetch(await signedRequestWithTicket("tok-1"), workerEnv);
    assert.equal(response.status, 206);
    const claimCall = calls.find((call) => call.url.includes("/drive/claim/"));
    assert.ok(claimCall, "the proxy must claim the ticket");
    assert.equal(claimCall.method, "POST");
    assert.match(claimCall.url, /\/drive\/claim\/tok-1$/);
    // The upstream request still carries the byte range, so transfers resume.
    assert.ok(calls.some((call) => call.url.includes("googleapis.com/drive/v3/files/")));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a spent allowance is reported as 429, not as a generic failure", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) {
      // The backend sets X-Error-Code; the proxy must forward it so the SPA
      // can show "daily allowance reached" instead of "too many requests".
      return new Response(JSON.stringify({ detail: "Daily download limit reached" }), {
        status: 429,
        headers: { "Retry-After": "4321", "X-Error-Code": "limit_reached" },
      });
    }
    return new Response("should not be reached", { status: 200 });
  };
  try {
    const workerEnv = { ...env, CLAIM_URL: "https://api.example.test" };
    const response = await worker.fetch(await signedRequestWithTicket("tok-2"), workerEnv);
    assert.equal(response.status, 429);
    assert.equal(response.headers.get("Retry-After"), "4321");
    assert.equal(response.headers.get("X-Error-Code"), "limit_reached");
    assert.equal(response.headers.get("Content-Type"), "application/json");
    assert.match(await response.text(), /Daily download limit reached/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("worker errors are structured JSON carrying an X-Error-Code", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = stubFetch(async () => new Response("should not be reached", { status: 200 }));
  try {
    // A request with no signature is refused before any upstream call.
    const request = new Request(
      "https://worker.example.test/dl/google/drive-file-123?name=paper.pdf",
      { headers: { Origin: testOrigin } },
    );
    const response = await worker.fetch(request, env);
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("X-Error-Code"), "invalid_signature");
    const body = await response.json();
    assert.equal(body.detail, "Missing or invalid signature");
    assert.equal(body.code, "invalid_signature");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a missing ticket is refused rather than served uncharged", async () => {
  // There is no longer a ticketless path: it would be a free-download bypass.
  const originalFetch = globalThis.fetch;
  let fetched = false;
  globalThis.fetch = async () => { fetched = true; return new Response("BYTES", { status: 200 }); };
  try {
    const response = await worker.fetch(await signedRequest("google", {}, ""), {
      ...env, CLAIM_URL: "https://api.test",
    });
    assert.equal(response.status, 403);
    assert.equal(fetched, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a media 404 from Drive answers upstream_error", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 200 });
    return new Response("{}", { status: 404, headers: { "Content-Type": "application/json" } });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /upstream_error/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("the ticket is inside the signature, so it cannot be stripped", async () => {  // Regression: the ticket was a separate unsigned query parameter, so deleting
  // "&ticket=..." made the proxy skip the claim entirely and stream the file --
  // an exhausted allowance could be bypassed by editing the URL.
  const fileId = "drive-file-123";
  const exp = String(Math.floor(Date.now() / 1000) + 60);
  const ticket = "tok-signed";
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env.DL_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sigFor = async (message) =>
    Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))).toString("base64url");

  // A signature minted for the ticketless message must not be accepted.
  const ticketlessSig = await sigFor(`google.${fileId}.${exp}`);
  const stripped = new Request(
    `https://worker.example.test/dl/google/${fileId}?exp=${exp}&sig=${ticketlessSig}&name=book.pdf`,
    { headers: { Origin: testOrigin } }
  );

  let fetched = false;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { fetched = true; return new Response("BYTES", { status: 200 }); };
  try {
    const response = await worker.fetch(stripped, { ...env, CLAIM_URL: "https://api.test" });
    assert.equal(response.status, 403, "a URL without a signed ticket must be refused");
    assert.equal(fetched, false, "no bytes may be fetched for an unsigned ticket");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("an upstream failure does not spend the allowance", async () => {
  // Regression: the claim ran before the fetch, so an upstream outage
  // charged the student for a download that never happened.
  const originalFetch = globalThis.fetch;
  let claimed = false;
  globalThis.fetch = async (url) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) {
      claimed = true;
      return new Response("{}", { status: 200 });
    }
    return new Response("{}", {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.equal(claimed, false, "no claim may be spent when upstream served no bytes");
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("a throwing Cache API degrades to asking the backend, never a 500", async () => {
  const originalFetch = globalThis.fetch;
  const originalCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      match: async () => { throw new TypeError("Invalid URL"); },
      put: async () => { throw new TypeError("Invalid URL"); },
    },
  };
  globalThis.fetch = stubFetch(async () => new Response("%PDF-bytes", { status: 200 }));
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "%PDF-bytes");
  } finally {
    globalThis.fetch = originalFetch;
    if (originalCaches === undefined) delete globalThis.caches;
    else globalThis.caches = originalCaches;
  }
});


test("the root path answers a health payload instead of throwing", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/"),
    env
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: "ok", source: "google-worker" });
});

test("a missing env binding degrades to a coded 503, never a thrown exception", async () => {
  const response = await worker.fetch(await signedRequest());
  assert.equal(response.status, 503);
  assert.match(await response.text(), /service_unavailable/);
});


test("an unreachable claim endpoint answers download_failed after all retries", async () => {
  const originalFetch = globalThis.fetch;
  let claimAttempts = 0;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) {
      claimAttempts += 1;
      throw new TypeError("fetch failed");
    }
    return new Response("%PDF-bytes", { status: 200 });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /download_failed/);
    // First attempt + the four configured backoff retries (delays zeroed in env).
    assert.equal(claimAttempts, 5);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a backend 500 on claim stays download_failed", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 500 });
    return new Response("%PDF-bytes", { status: 200 });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /download_failed/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("a claim fetch that fails once is retried and then succeeds", async () => {
  const originalFetch = globalThis.fetch;
  let attempts = 0;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) {
      attempts += 1;
      if (attempts === 1) throw new TypeError("fetch failed");
      return new Response("{}", { status: 200 });
    }
    return new Response("%PDF-bytes", { status: 200 });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "%PDF-bytes");
    assert.equal(attempts, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a 404 from the claim route answers download_failed", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).includes("oauth2.googleapis.com/token")) return tokenResponse();
    if (String(url).includes("/drive/claim/")) return new Response("{}", { status: 404 });
    return new Response("%PDF-bytes", { status: 200 });
  };
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /download_failed/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("a missing service account config is a coded 503 before any upstream fetch", async () => {
  const originalFetch = globalThis.fetch;
  let fetched = false;
  globalThis.fetch = async () => { fetched = true; return new Response("x", { status: 200 }); };
  try {
    const response = await worker.fetch(
      await signedRequest(),
      { ...env, GOOGLE_SERVICE_ACCOUNT_JSON: "" }
    );
    assert.equal(response.status, 503);
    assert.match(await response.text(), /service_unavailable/);
    assert.equal(fetched, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
