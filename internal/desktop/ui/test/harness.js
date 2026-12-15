// A tiny in-engine test harness: each result is posted to the Go test as
// {test, ok, msg}; "__done__" ends the run.
const tests = [];

export function test(name, fn) {
  tests.push({ name, fn });
}

export function assert(cond, msg) {
  if (!cond) throw new Error(msg || "assertion failed");
}

export function eq(got, want, msg) {
  if (got !== want) throw new Error(`${msg ? msg + ": " : ""}got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

export function throws(fn, msg) {
  try {
    fn();
  } catch {
    return;
  }
  throw new Error(msg || "did not throw");
}

export function frame() {
  return new Promise((resolve) => requestAnimationFrame(() => resolve()));
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function post(result) {
  chrome.webview.postMessage(JSON.stringify(result));
}

export async function run() {
  for (const t of tests) {
    let ok = true;
    let msg = "";
    try {
      await t.fn();
    } catch (e) {
      ok = false;
      msg = String((e && e.stack) || e);
    }
    post({ test: t.name, ok, msg });
  }
  post({ test: "__done__", ok: true, msg: "" });
}
