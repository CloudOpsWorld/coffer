import { test, assert, eq, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { setScope } from "../js/keys.js";
import { renderQuick } from "../js/screens/quick.js";
import { fakeBridge, fakeEvents, frames, press } from "./fake.js";

const list = [
  { id: "a", name: "aws prod", type: "api-token", fields: [{ name: "token", kind: "password", level: "secret" }] },
  { id: "g", name: "github", type: "login", fields: [
    { name: "username", kind: "text", level: "plain", value: "alice" },
    { name: "password", kind: "password", level: "secret" },
    { name: "otp", kind: "totp", level: "secret" },
  ] },
];
const types = [{ type: "login", main: "password" }, { type: "api-token", main: "token" }];

async function mount() {
  const f = document.getElementById("fixture");
  clear(f);
  const fb = fakeBridge({ list, types, copy: { clearsIn: 30 }, "quick-hide": {}, totp: { code: "123456", secondsLeft: 20, period: 30, digits: 6 } });
  setScope("quick");
  const q = renderQuick(f, { call: fb.call, events: fakeEvents() });
  await frames(3);
  await sleep(5);
  const input = f.querySelector("input.quick-search");
  return { f, fb, q, input };
}

const type = (input, v) => {
  input.value = v;
  input.dispatchEvent(new Event("input", { bubbles: true }));
};

test("quick: Enter copies the main field, then hides", async () => {
  const { fb, q, input } = await mount();
  try {
    assert(input, "no search field");
    eq(document.activeElement, input, "search not focused");
    type(input, "git");
    press("Enter", {}, input);
    await sleep(5);
    const c = fb.calls.find((x) => x.action === "copy");
    assert(c, "no copy");
    eq(c.args.item + "/" + c.args.field, "g/password", "copied field");
    eq(fb.count("quick-hide"), 1, "not hidden after the copy");
  } finally {
    q.cleanup();
  }
});

test("quick: Tab chooses a field and Enter copies it", async () => {
  const { f, fb, q, input } = await mount();
  try {
    type(input, "github");
    press("Tab", {}, input);
    assert(f.querySelector(".qfield.chosen").textContent.includes("username"), "first field not chosen");
    press("Tab", {}, input);
    assert(f.querySelector(".qfield.chosen").textContent.includes("password"), "second field not chosen");
    press("Tab", { shiftKey: true }, input);
    press("Enter", {}, input);
    await sleep(5);
    const c = fb.calls.find((x) => x.action === "copy");
    eq(c.args.item + "/" + c.args.field, "g/username", "copied field");
  } finally {
    q.cleanup();
  }
});

test("quick: Ctrl+T shows the TOTP code", async () => {
  const { f, fb, q, input } = await mount();
  try {
    type(input, "github");
    press("t", { ctrlKey: true }, input);
    await sleep(5);
    eq(fb.count("totp"), 1, "totp calls");
    assert(f.textContent.includes("123456"), "code not shown");
  } finally {
    q.cleanup();
  }
});

test("quick: Esc hides", async () => {
  const { fb, q, input } = await mount();
  try {
    press("Escape", {}, input);
    await sleep(5);
    eq(fb.count("quick-hide"), 1, "quick-hide calls");
    eq(fb.count("copy"), 0, "copied on Esc");
  } finally {
    q.cleanup();
  }
});
