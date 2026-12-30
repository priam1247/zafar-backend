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
  PANEL_BASE_URL: "https://panel.example.test",
};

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

test("Google paths are not served here - there is no Google Drive path anymore", async () => {
  const originalFetch = globalThis.fetch;
  let fetched = false;
  globalThis.fetch = async () => { fetched = true; return new Response("x", { status: 200 }); };
  try {
    const response = await worker.fetch(
      new Request("https://worker.example.test/dl/google/drive-file-123?exp=9999999999&sig=x&ticket=y", {
        headers: { Origin: testOrigin },
      }),
      env
    );
    assert.equal(response.status, 404);
    assert.match(await response.text(), /not_found/);
    assert.equal(fetched, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Drime paths proxy to the panel with path, signed query and Range intact", async () => {
  const originalFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, options) => {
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

test("worker errors are structured JSON carrying an X-Error-Code", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/dl/drime/abc123XYZ?exp=1&sig=x&ticket=y", {
      headers: { Origin: testOrigin },
    }),
    { ...env, PANEL_BASE_URL: "" }
  );
  assert.equal(response.status, 503);
  assert.equal(response.headers.get("X-Error-Code"), "service_unavailable");
  const body = await response.json();
  assert.equal(body.detail, "Download service unavailable");
  assert.equal(body.code, "service_unavailable");
});

test("the root path answers a health payload instead of throwing", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/"),
    env
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: "ok", source: "download-proxy" });
});

test("a missing env binding degrades to a coded 503, never a thrown exception", async () => {
  const response = await worker.fetch(
    new Request("https://worker.example.test/dl/drime/abc123XYZ?exp=1&sig=x&ticket=y")
  );
  assert.equal(response.status, 503);
  assert.match(await response.text(), /service_unavailable/);
});
