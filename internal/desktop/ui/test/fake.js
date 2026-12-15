// Fakes for screen tests: a bridge call that records requests and answers
// from a table, and an event source the test fires.
export function fakeBridge(answers) {
  const calls = [];
  const call = (action, args = {}) => {
    calls.push({ action, args });
    const a = answers[action];
    if (a === undefined) return Promise.reject({ code: "bad-request", err: "unexpected " + action });
    try {
      const v = typeof a === "function" ? a(args, calls) : a;
      return v instanceof Promise ? v : Promise.resolve(v);
    } catch (e) {
      return Promise.reject(e);
    }
  };
  return { call, calls, count: (action) => calls.filter((c) => c.action === action).length };
}

export function fakeEvents() {
  const handlers = new Map();
  return {
    on(kind, fn) {
      if (!handlers.has(kind)) handlers.set(kind, new Set());
      handlers.get(kind).add(fn);
      return () => handlers.get(kind).delete(fn);
    },
    fire(kind, m = {}) {
      for (const fn of handlers.get(kind) || []) fn({ event: kind, ...m });
    },
  };
}

export async function frames(n = 3) {
  for (let i = 0; i < n; i++) await new Promise((r) => requestAnimationFrame(r));
}

export function press(key, mods = {}, target = document.activeElement || document.body) {
  const e = new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true, ...mods });
  target.dispatchEvent(e);
  return e;
}
