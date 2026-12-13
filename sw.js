/* TOFWeb3D Cross-Origin Isolation & In-Memory AES-256-GCM Virtual Asset Service Worker */
const DB_NAME = "tofweb3d_vault_session_v2";
const STORE = "auth";
const SESSION_KEY = "active_cc5fe3ad79b9";
const BUILD_REV = "e7a4fb919c86";

let memKey = null;
let memManifest = null;
const smallPlainCache = new Map();

const COI_HEADERS = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
};

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) {
        req.result.createObjectStore(STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function restoreFromIDB() {
  if (memKey && memManifest) return true;
  try {
    const db = await openDB();
    const rec = await new Promise((resolve) => {
      const tx = db.transaction(STORE, "readonly");
      const r = tx.objectStore(STORE).get(SESSION_KEY);
      r.onsuccess = () => { db.close(); resolve(r.result || null); };
      r.onerror = () => { db.close(); resolve(null); };
    });
    if (!rec || !rec.rawKey || !rec.manifest) return false;
    memKey = await crypto.subtle.importKey(
      "raw",
      rec.rawKey,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    if (rec.rev !== BUILD_REV) {
      const scopeUrl = new URL(self.registration.scope);
      const manResp = await fetch(new URL("vault/manifest.enc", scopeUrl).toString(), { cache: "no-store" });
      if (!manResp.ok) return false;
      const manBuf = new Uint8Array(await manResp.arrayBuffer());
      const manPlain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: manBuf.slice(0, 12) },
        memKey,
        manBuf.slice(12)
      );
      memManifest = JSON.parse(new TextDecoder().decode(manPlain));
      smallPlainCache.clear();
      try {
        const db2 = await openDB();
        await new Promise((res) => {
          const tx2 = db2.transaction(STORE, "readwrite");
          tx2.objectStore(STORE).put({ rawKey: rec.rawKey, manifest: memManifest, rev: BUILD_REV, ts: Date.now() }, SESSION_KEY);
          tx2.oncomplete = () => { db2.close(); res(); };
          tx2.onerror = () => { db2.close(); res(); };
        });
      } catch (_) {}
      return true;
    }
    memManifest = rec.manifest;
    return true;
  } catch (_) {
    return false;
  }
}

async function wipeAuth() {
  memKey = null;
  memManifest = null;
  smallPlainCache.clear();
  try {
    const db = await openDB();
    await new Promise((resolve) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).clear();
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); resolve(); };
    });
  } catch (_) {}
}

self.addEventListener("message", (event) => {
  const data = event.data || {};
  const port = event.ports && event.ports[0];
  if (data.type === "UNLOCK") {
    crypto.subtle
      .importKey("raw", data.rawKey, { name: "AES-GCM" }, false, ["decrypt"])
      .then((k) => {
        memKey = k;
        memManifest = data.manifest;
        smallPlainCache.clear();
        if (port) port.postMessage({ ok: true });
      })
      .catch(() => {
        if (port) port.postMessage({ ok: false });
      });
  } else if (data.type === "LOCK") {
    wipeAuth().then(() => {
      if (port) port.postMessage({ ok: true });
    });
  }
});

function withCOI(resp) {
  if (resp.status === 0) return resp;
  const headers = new Headers(resp.headers);
  for (const [k, v] of Object.entries(COI_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

async function serveEncryptedEntry(relPath, entry, scopeUrl) {
  if (smallPlainCache.has(relPath)) {
    const cachedBuf = smallPlainCache.get(relPath);
    return new Response(cachedBuf.slice(0), {
      status: 200,
      headers: {
        "Content-Type": entry.mime,
        "Cache-Control": "no-store",
        ...COI_HEADERS,
      },
    });
  }

  const encUrl = new URL("vault/" + entry.enc, scopeUrl).toString();
  const netResp = await fetch(encUrl, { cache: "no-store" });
  if (!netResp.ok) {
    throw new Error("Missing encrypted asset: " + netResp.status);
  }
  const encBytes = new Uint8Array(await netResp.arrayBuffer());
  const iv = encBytes.slice(0, 12);
  const ct = encBytes.slice(12);
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, memKey, ct);

  // Cache files <= 4 MB in RAM for instant subsequent reloads/workers
  if (plainBuf.byteLength <= 4 * 1024 * 1024) {
    smallPlainCache.set(relPath, plainBuf);
  }

  return new Response(plainBuf, {
    status: 200,
    headers: {
      "Content-Type": entry.mime,
      "Cache-Control": "no-store",
      ...COI_HEADERS,
    },
  });
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  const scopeUrl = new URL(self.registration.scope);

  if (url.origin !== scopeUrl.origin || !url.pathname.startsWith(scopeUrl.pathname)) {
    return;
  }

  const relPathRaw = url.pathname.slice(scopeUrl.pathname.length);
  const relPath = relPathRaw === "" ? "index.html" : relPathRaw;

  // Handle static-host telemetry POSTs cleanly so benchmark UI succeeds without a backend
  if (req.method === "POST" && (relPath === "telemetry" || relPath === "api/save_bench")) {
    event.respondWith(
      new Response('{"ok":true,"mode":"static_client"}', {
        status: 200,
        headers: { "Content-Type": "application/json", ...COI_HEADERS },
      })
    );
    return;
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    return;
  }

  // Pass bootstrap & encrypted vault files directly to network with COI headers
  if (relPath === "sw.js" || relPath.startsWith("vault/")) {
    event.respondWith(fetch(req).then(withCOI));
    return;
  }

  event.respondWith(
    (async () => {
      if (url.searchParams.get("lock") === "1") {
        await wipeAuth();
        const netResp = await fetch(new URL("index.html", scopeUrl).toString(), { cache: "no-store" });
        return withCOI(netResp);
      }

      const unlocked = await restoreFromIDB();
      if (unlocked && memManifest && Object.prototype.hasOwnProperty.call(memManifest, relPath)) {
        try {
          return await serveEncryptedEntry(relPath, memManifest[relPath], scopeUrl);
        } catch (_) {
          await wipeAuth();
          if (relPath === "index.html") {
            const gateResp = await fetch(new URL("index.html", scopeUrl).toString(), { cache: "no-store" });
            return withCOI(gateResp);
          }
        }
      }

      const netResp = await fetch(req, { cache: "no-store" });
      return withCOI(netResp);
    })()
  );
});
