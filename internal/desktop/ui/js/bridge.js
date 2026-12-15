// The page's only way out: requests to the host's fixed action table
// (desktop spec §8.4), and events the host posts.
const wv = globalThis.chrome && globalThis.chrome.webview;
const pending = new Map();
const handlers = new Map();
let nextID = 1;

if (wv) {
  wv.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || typeof m !== "object") return;
    if (typeof m.id === "number" && pending.has(m.id)) {
      const p = pending.get(m.id);
      pending.delete(m.id);
      if (m.ok) p.resolve(m.data);
      else p.reject({ code: m.code || "error", err: m.err || "" });
      return;
    }
    if (typeof m.event === "string") {
      for (const fn of handlers.get(m.event) || []) fn(m);
    }
  });
}

// call asks the host for action; it resolves with the reply's data or
// rejects with {code, err}.
export function call(action, args = {}) {
  if (!wv) return Promise.reject({ code: "error", err: "no host" });
  const id = nextID++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    wv.postMessage(JSON.stringify({ id, action, args }));
  });
}

// onEvent calls fn for each host event {event: kind, ...}; it returns a
// function that stops it.
export function onEvent(kind, fn) {
  if (!handlers.has(kind)) handlers.set(kind, new Set());
  handlers.get(kind).add(fn);
  return () => handlers.get(kind).delete(fn);
}

// events is onEvent as the screens take it (tests pass a fake).
export const events = { on: onEvent };

// secret encodes a secret argument: base64 of its UTF-8.
export function secret(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  bytes.fill(0);
  return btoa(bin);
}
