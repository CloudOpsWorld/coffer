import { test, assert, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { setScope } from "../js/keys.js";
import { renderVault } from "../js/screens/vault.js";
import { fakeBridge, fakeEvents, frames } from "./fake.js";

// TestSearchFluency (desktop spec §9): over 200 keystrokes on a 5,000-item
// vault, the 95th percentile from the input event to the list updated
// (filter, list rows, detail) is at most 16 ms.
test("bench: search p95 ≤ 16 ms per keystroke at 5,000 items", async () => {
  const words = ["github", "aws", "prod", "deploy", "mail", "bank", "router", "vpn"];
  const items = [];
  for (let i = 0; i < 5000; i++) {
    const w = words[i % words.length];
    items.push({
      id: "id" + i,
      name: `${w} ${i}`,
      type: i % 3 ? "login" : "api-token",
      tags: i % 7 ? [] : ["team", w],
      fields: [
        { name: "username", kind: "text", level: "plain", value: `user${i}@example.com` },
        { name: "url", kind: "url", level: "plain", value: `https://${w}.example.com/${i}` },
        { name: "password", kind: "password", level: "secret" },
      ],
    });
  }
  const f = document.getElementById("fixture");
  clear(f);
  f.style.height = "700px";
  const fb = fakeBridge({ list: items, types: [{ type: "login", main: "password" }, { type: "api-token", main: "token" }] });
  setScope("vault");
  const v = renderVault(f, { call: fb.call, events: fakeEvents() });
  await frames(5);
  await sleep(10);
  const input = f.querySelector("input.search");
  const times = [];
  try {
    for (let k = 0; k < 200; k++) {
      const w = words[k % words.length];
      const n = (k % w.length) + 1; // type the word letter by letter, then the next
      input.value = n === w.length && k % 3 === 0 ? w + " " + (k % 10) : w.slice(0, n);
      const t0 = performance.now();
      input.dispatchEvent(new Event("input", { bubbles: true }));
      times.push(performance.now() - t0);
      if (k % 20 === 0) await frames(1); // let layout happen as it would between keys
    }
  } finally {
    v.cleanup();
  }
  times.sort((a, b) => a - b);
  const p95 = times[Math.floor(times.length * 0.95)];
  const max = times[times.length - 1];
  chrome.webview.postMessage(JSON.stringify({ test: "__metric__", ok: true, msg: `p95 ${p95.toFixed(2)} ms, max ${max.toFixed(2)} ms` }));
  assert(p95 <= 16, `p95 ${p95.toFixed(1)} ms over 200 keystrokes (budget 16 ms), max ${max.toFixed(1)} ms`);
});
