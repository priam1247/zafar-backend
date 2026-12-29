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
const env = {
  ALLOWED_ORIGINS: testOrigin,
  DL_SECRET: "unit-test-signing-secret",
  CLAIM_URL: "https://api.example.test",
  CLAIM_RETRY_DELAYS: "0,0,0,0",
  DRIME_API_KEY: "unit-test-drime-key",
};

let claimCalls = [];

/** Stub fetch: claims are counted + answered 200 unless overridden; everything else is `upstream`. */
function stubFetch(upstream, claimResponder) {
  return async (url, options) => {
    if (String(url).includes("/drive/claim/")) {
      claimCalls.push(String(url));
      return claimResponder
        ? claimResponder()
        : new Response("{}", { status: 200 });
    }
    return upstream(url, options);
  };
}

const TEST_TICKET = "tok-default";

async function signedRequest(source = "drime", headers = {}, ticket = TEST_TICKET) {
  const fileId = "drime-file-456";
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

test("only the production origin receives CORS permission", async () => {
  const workerEnv = { ...env, ALLOWED_ORIGINS: "https://studymw.netlibrary.dpdns.org" };
  const allowed = await worker.fetch(new Request("https://worker.example.test/missing", {
    headers: { Origin: "https://studymw.netlibrary.dpdns.org" },
  }), workerEnv);
  assert.equal(allowed.status, 404);
  assert.equal(allowed.headers.get("Access-Control-Allow-Origin"), "https://studymw.netlibrary.dpdns.org");

  const denied = await worker.fetch(new Request("https://worker.example.test/missing", {
    headers: { Origin: "https://library.zafarh.dpdns.org" },
  }), workerEnv);
  assert.equal(denied.headers.get("Access-Control-Allow-Origin"), null);
});

test("Drime downloads use the Drime API key and preserve Range responses", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  let upstreamUrl;
  let authorization;
  let upstreamRange;
  globalThis.fetch = stubFetch(async (url, options) => {
    upstreamUrl = String(url);
    authorization = options.headers.get("Authorization");
    upstreamRange = options.headers.get("Range");
    return new Response("drime partial bytes", {
      status: 206,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Range": "bytes 0-18/100",
        "Accept-Ranges": "bytes",
      },
    });
  });
  try {
    const response = await worker.fetch(
      await signedRequest("drime", { Range: "bytes=0-18" }),
      env
    );
    assert.equal(upstreamUrl, "https://app.drime.cloud/api/v1/file-entries/download/drime-file-456");
    assert.equal(authorization, "Bearer unit-test-drime-key");
    assert.equal(upstreamRange, "bytes=0-18");
    assert.equal(response.status, 206);
    assert.equal(response.headers.get("Content-Range"), "bytes 0-18/100");
    assert.equal(await response.text(), "drime partial bytes");
    assert.equal(claimCalls.length, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Google paths are not served here - Google belongs to the Drive Worker", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  let upstreamCalled = false;
  globalThis.fetch = stubFetch(async () => {
    upstreamCalled = true;
    return new Response("should not happen", { status: 200 });
  });
  try {
    const response = await worker.fetch(await signedRequest("google"), env);
    assert.equal(response.status, 404);
    assert.equal(upstreamCalled, false);
    assert.equal(claimCalls.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a tampered ticket fails signature verification before any fetch or claim", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  globalThis.fetch = stubFetch(async () => new Response("%PDF-bytes", { status: 200 }));
  try {
    const signed = await signedRequest("drime", {}, "tok-real");
    const tamperedUrl = new URL(signed.url);
    tamperedUrl.searchParams.set("ticket", "tok-tampered");
    const response = await worker.fetch(
      new Request(tamperedUrl, { headers: signed.headers }),
      env
    );
    assert.equal(response.status, 403);
    assert.equal(claimCalls.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("an HTML error page from Drime is a 502 and spends no allowance", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  globalThis.fetch = stubFetch(async () => new Response("<html>error page</html>", {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  }));
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /could not be fetched/);
    assert.equal(claimCalls.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a refused claim (429) reaches the student with Retry-After and the backend code", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  globalThis.fetch = stubFetch(
    async () => new Response("%PDF-bytes", { status: 200 }),
    () => new Response(JSON.stringify({ detail: "Daily download limit reached" }), {
      status: 429,
      headers: {
        "Content-Type": "application/json",
        "Retry-After": "3600",
        "X-Error-Code": "limit_reached",
      },
    })
  );
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 429);
    assert.equal(response.headers.get("Retry-After"), "3600");
    assert.equal(response.headers.get("X-Error-Code"), "limit_reached");
    assert.match(await response.text(), /Daily download limit reached/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("the root path answers a health payload instead of throwing", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/"),
    env
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: "ok", source: "drime-worker" });
});

test("a missing env binding degrades to a coded 503, never a thrown exception", async () => {
  const response = await worker.fetch(await signedRequest());
  assert.equal(response.status, 503);
  assert.match(await response.text(), /service_unavailable/);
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


test("an unreachable claim endpoint is coded claim_unreachable, distinct from a backend error", async () => {
  const originalFetch = globalThis.fetch;
  claimCalls = [];
  globalThis.fetch = stubFetch(
    async () => new Response("%PDF-bytes", { status: 200 }),
    () => { throw new TypeError("fetch failed"); }
  );
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /claim_unreachable/);
    // First attempt + the four configured backoff retries (delays zeroed in env).
    assert.equal(claimCalls.length, 5);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a backend 500 on claim stays download_failed", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = stubFetch(
    async () => new Response("%PDF-bytes", { status: 200 }),
    () => new Response("{}", { status: 500 })
  );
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
  claimCalls = [];
  let attempts = 0;
  globalThis.fetch = stubFetch(
    async () => new Response("%PDF-bytes", { status: 200 }),
    () => {
      attempts += 1;
      if (attempts === 1) throw new TypeError("fetch failed");
      return new Response("{}", { status: 200 });
    }
  );
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "%PDF-bytes");
    assert.equal(attempts, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a 404 from the claim route is coded claim_not_found (wrong CLAIM_URL host)", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = stubFetch(
    async () => new Response("%PDF-bytes", { status: 200 }),
    () => new Response("{}", { status: 404 })
  );
  try {
    const response = await worker.fetch(await signedRequest(), env);
    assert.equal(response.status, 502);
    assert.match(await response.text(), /claim_not_found/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
