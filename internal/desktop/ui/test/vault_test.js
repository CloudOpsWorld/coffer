import { test, assert, eq, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { setScope } from "../js/keys.js";
import { filter } from "../js/search.js";
import { renderVault } from "../js/screens/vault.js";
import { fakeBridge, fakeEvents, frames, press } from "./fake.js";

function items(n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push({
      id: "id" + i,
      name: (i % 2 ? "github " : "aws ") + i,
      type: i % 3 ? "login" : "api-token",
      tags: i % 5 ? [] : ["prod"],
      fields: [
        { name: "username", kind: "text", level: "plain", value: "user" + i },
        { name: "password", kind: "password", level: "secret" },
      ],
    });
  }
  return out;
}

const types = [
  { type: "login", main: "password" },
  { type: "api-token", main: "token" },
];

async function mount(list) {
  const f = document.getElementById("fixture");
  clear(f);
  f.style.height = "600px";
  const fb = fakeBridge({ list, types, copy: { clearsIn: 30 } });
  setScope("vault");
  const v = renderVault(f, { call: fb.call, events: fakeEvents() });
  await frames(5);
  await sleep(10);
  return { f, fb, v };
}

test("vault: search narrows 5,000 items on each keystroke", async () => {
  const all = items(5000);
  const { f, v } = await mount(all);
  try {
    eq(v.list.items.length, 5000, "items listed");
    const input = f.querySelector("input.search");
    assert(input, "no search field");
    let worst = 0;
    for (const q of ["g", "gi", "git", "gith", "githu", "github", "github 1", "github 12"]) {
      input.value = q;
      const t0 = performance.now();
      input.dispatchEvent(new Event("input", { bubbles: true }));
      worst = Math.max(worst, performance.now() - t0);
      eq(v.list.items.length, filter(all, q).length, "items for " + q);
    }
    assert(worst <= 16, `a keystroke took ${worst.toFixed(1)} ms (budget 16 ms)`);
    press("Escape", {}, input);
    eq(input.value, "", "Esc did not clear the search");
    eq(v.list.items.length, 5000, "items after Esc");
  } finally {
    v.cleanup();
  }
});

test("vault: arrows move the selection and show the item", async () => {
  const { f, v } = await mount(items(20));
  try {
    eq(v.list.sel, 0, "first item selected");
    press("ArrowDown");
    press("ArrowDown");
    press("ArrowUp");
    eq(v.list.sel, 1, "selection");
    await frames(2);
    assert(f.querySelector(".detail h1").textContent.includes("github 1"), "detail: " + f.querySelector(".detail h1").textContent);
  } finally {
    v.cleanup();
  }
});

test("vault: Enter copies the main field, Ctrl+Shift+C the password, Ctrl+F finds", async () => {
  const { f, fb, v } = await mount(items(20));
  try {
    press("Enter"); // item 0: api-token, main "token"
    press("ArrowDown");
    press("Enter"); // item 1: login, main "password"
    press("C", { ctrlKey: true, shiftKey: true });
    await sleep(10);
    const copies = fb.calls.filter((c) => c.action === "copy").map((c) => c.args.item + "/" + c.args.field);
    eq(JSON.stringify(copies), JSON.stringify(["id0/token", "id1/password", "id1/password"]), "copies");
    press("f", { ctrlKey: true });
    eq(document.activeElement, f.querySelector("input.search"), "Ctrl+F did not focus search");
  } finally {
    v.cleanup();
  }
});

test("vault: badges for locked, below-template and unavailable", async () => {
  const list = items(3);
  list[0].locked = true;
  list[1].fields[0].below_template = true;
  list[2].unavailable = ["ssh: private key is locked"];
  const { f, v } = await mount(list);
  try {
    const rows = [...f.querySelectorAll(".vrow")].filter((r) => !r.hidden);
    assert(rows[0].textContent.includes("🔒"), "no lock badge: " + rows[0].textContent);
    assert(rows[1].textContent.includes("below template"), "no below-template badge: " + rows[1].textContent);
    assert(rows[2].textContent.includes("ssh: private key is locked"), "no unavailable reason: " + rows[2].textContent);
  } finally {
    v.cleanup();
  }
});
