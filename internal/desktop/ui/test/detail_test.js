import { test, assert, eq, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { renderDetail } from "../js/screens/detail.js";
import { fakeBridge, fakeEvents } from "./fake.js";

const item = {
  id: "i1",
  name: "github",
  type: "login",
  tags: [],
  fields: [
    { name: "username", kind: "text", level: "plain", value: "alice" },
    { name: "password", kind: "password", level: "secret" },
    { name: "pin", kind: "pin", level: "locked" },
    { name: "otp", kind: "totp", level: "secret" },
  ],
};

function mount(it, answers, opts = {}) {
  const f = document.getElementById("fixture");
  clear(f);
  const fb = fakeBridge(answers);
  const ev = fakeEvents();
  const d = renderDetail(f, it, { call: fb.call, events: ev, ...opts });
  return { f, fb, ev, d };
}

function field(f, name) {
  return f.querySelector(`[data-field="${name}"]`);
}

function button(row, label) {
  return [...row.querySelectorAll("button")].find((b) => b.textContent === label);
}

// reveal clicks Reveal and waits for the value: it is shown when the bridge
// call's promise settles, which a zero timer follows. An animation frame
// can come later than a test's short hide timer on a slow machine (CI).
async function reveal(f, name) {
  button(field(f, name), "Reveal").click();
  await sleep(0);
}

const answers = { reveal: { value: "hunter2" }, copy: { clearsIn: 30 } };

test("detail: a reveal hides after the timer", async () => {
  const { f, d } = mount(item, answers, { hideAfter: 50 });
  try {
    await reveal(f, "password");
    assert(field(f, "password").textContent.includes("hunter2"), "not revealed");
    await sleep(120);
    assert(!field(f, "password").textContent.includes("hunter2"), "still shown after the timer");
    assert(button(field(f, "password"), "Reveal"), "Reveal not offered again");
  } finally {
    d.cleanup();
  }
});

test("detail: a reveal hides on blur", async () => {
  const { f, d } = mount(item, answers);
  try {
    await reveal(f, "password");
    assert(field(f, "password").textContent.includes("hunter2"), "not revealed");
    window.dispatchEvent(new Event("blur"));
    assert(!field(f, "password").textContent.includes("hunter2"), "still shown after blur");
  } finally {
    d.cleanup();
  }
});

test("detail: a reveal hides on locked", async () => {
  const { f, ev, d } = mount(item, answers);
  try {
    await reveal(f, "password");
    ev.fire("locked");
    assert(!field(f, "password").textContent.includes("hunter2"), "still shown after locked");
  } finally {
    d.cleanup();
  }
});

test("detail: copy says it clears", async () => {
  const { f, fb, d } = mount(item, answers);
  try {
    button(field(f, "password"), "Copy").click();
    await sleep(5);
    eq(fb.count("copy"), 1, "copy calls");
    assert(f.textContent.includes("Copied, clears in 30 s"), "no copy notice: " + f.textContent);
  } finally {
    d.cleanup();
  }
});

test("detail: a secret TOTP seed is fetched once, never again by itself", async () => {
  // A "second" of 20 ms; a period of 2 s; two periods = 80 ms.
  const { f, fb, d } = mount(item, { totp: { code: "123456", secondsLeft: 2, period: 2, digits: 6 } }, { second: 20 });
  try {
    button(field(f, "otp"), "Show code").click();
    await sleep(5);
    assert(field(f, "otp").textContent.includes("123456"), "code not shown");
    await sleep(120);
    eq(fb.count("totp"), 1, "totp calls over two periods");
    assert(!field(f, "otp").textContent.includes("123456"), "expired code still shown");
    assert(button(field(f, "otp"), "Show code"), "Show code not offered again");
  } finally {
    d.cleanup();
  }
});

test("detail: a plain TOTP seed refreshes once per period", async () => {
  const plain = { ...item, fields: [{ name: "otp", kind: "totp", level: "plain" }] };
  const { f, fb, d } = mount(plain, { totp: { code: "654321", secondsLeft: 2, period: 2, digits: 6 } }, { second: 20, hasFocus: () => true });
  try {
    await sleep(5);
    assert(field(f, "otp").textContent.includes("654321"), "code not shown");
    await sleep(100); // 2.5 periods
    const n = fb.count("totp");
    assert(n >= 3 && n <= 4, `totp calls over 2.5 periods: ${n}, want 3 (first + one per period)`);
  } finally {
    d.cleanup();
  }
  const n = fb.count("totp");
  await sleep(60);
  eq(fb.count("totp"), n, "calls after cleanup");
});

test("detail: a plain TOTP seed does not renew while the window is in the background", async () => {
  const plain = { ...item, fields: [{ name: "otp", kind: "totp", level: "plain" }] };
  const { f, fb, d } = mount(plain, { totp: { code: "654321", secondsLeft: 1, period: 1, digits: 6 } }, { second: 10, hasFocus: () => false });
  try {
    await sleep(80);
    eq(fb.count("totp"), 1, "totp calls without focus");
    const show = [...field(f, "otp").querySelectorAll("button")].find((b) => b.textContent === "Show code");
    assert(show && !show.hidden, "Show code not offered");
  } finally {
    d.cleanup();
  }
});

test("detail: a plain TOTP seed stops renewing after 10 periods", async () => {
  const plain = { ...item, fields: [{ name: "otp", kind: "totp", level: "plain" }] };
  const { f, fb, d } = mount(plain, { totp: { code: "654321", secondsLeft: 1, period: 1, digits: 6 } }, { second: 4, hasFocus: () => true });
  try {
    await sleep(250);
    eq(fb.count("totp"), 11, "totp calls (first + 10 renewals)");
    const show = [...field(f, "otp").querySelectorAll("button")].find((b) => b.textContent === "Show code");
    assert(show && !show.hidden, "Show code not offered after the renewals");
  } finally {
    d.cleanup();
  }
});

test("detail: a locked field asks for its lock password and sends it", async () => {
  let tries = 0;
  const { f, fb, d } = mount(item, {
    reveal: (args) => {
      tries++;
      if (tries === 1) return Promise.reject({ code: "wrong-lock-password", err: "wrong lock password" });
      return { value: "4321" };
    },
  });
  try {
    button(field(f, "pin"), "Reveal").click();
    await sleep(5);
    const dlg = document.querySelector(".lockdlg");
    assert(dlg, "no lock password dialog");
    const input = dlg.querySelector("input");
    input.value = "wrong";
    dlg.querySelector("button.primary").click();
    await sleep(5);
    assert(dlg.textContent.includes("wrong lock password"), "agent's text not shown: " + dlg.textContent);
    eq(input.value, "", "field not cleared");
    eq(fb.calls[0].args.lock, btoa("wrong"), "lock argument");
    input.value = "right";
    dlg.querySelector("button.primary").click();
    await sleep(5);
    eq(document.querySelector(".lockdlg"), null, "dialog still open");
    assert(field(f, "pin").textContent.includes("4321"), "locked value not revealed");
    eq(fb.calls[1].args.lock, btoa("right"), "second lock argument");
  } finally {
    d.cleanup();
    document.querySelectorAll(".lockdlg").forEach((n) => n.remove());
  }
});

const lockedKey = {
  id: "k1",
  name: "deploy",
  type: "ssh-key",
  tags: [],
  locked: true,
  fields: [
    { name: "private-key", kind: "ssh-private-key", level: "locked" },
    { name: "public-key", kind: "ssh-public-key", level: "plain", value: "ssh-ed25519 AAAA" },
  ],
};

function toggle(f) {
  return f.querySelector("label.appunlock input[type=checkbox]");
}

test("detail: a locked ssh-key offers one-use unlock for SSH", async () => {
  for (const on of [false, true]) {
    const { f, fb, d } = mount({ ...lockedKey, app_unlock: on }, { "app-unlock": null });
    try {
      const box = toggle(f);
      assert(box, "no toggle");
      assert(f.querySelector("label.appunlock").textContent.includes("Allow one-use unlock for SSH"), "label");
      eq(box.checked, on, "reflects app_unlock");
      box.click();
      await sleep(5);
      eq(fb.count("app-unlock"), 1, "calls");
      eq(JSON.stringify(fb.calls[0].args), JSON.stringify({ item: "k1", on: !on }), "args");
      eq(box.checked, !on, "toggled");
    } finally {
      d.cleanup();
    }
  }
});

test("detail: a refused toggle goes back and says why", async () => {
  const { f, d } = mount(lockedKey, { "app-unlock": () => Promise.reject({ code: "denied", err: "denied by the user" }) });
  try {
    const box = toggle(f);
    box.click();
    await sleep(5);
    eq(box.checked, false, "not reverted");
    assert(f.querySelector(".toast").textContent.includes("denied by the user"), "no error shown");
  } finally {
    d.cleanup();
  }
});

test("detail: a locked login password offers one-use unlock for git", () => {
  const login = { ...item, id: "g1", locked: true, fields: [{ name: "password", kind: "password", level: "locked" }] };
  const { f, d } = mount(login, {});
  try {
    assert(toggle(f), "no toggle");
    assert(f.querySelector("label.appunlock").textContent.includes("git"), "label");
  } finally {
    d.cleanup();
  }
});

test("detail: no toggle without a locked SSH key or git field", () => {
  const plainKey = { ...lockedKey, locked: false, fields: [{ name: "private-key", kind: "ssh-private-key", level: "secret" }] };
  for (const it of [item, plainKey]) {
    const { f, d } = mount(it, {});
    try {
      eq(toggle(f), null, `toggle on ${it.name}`);
    } finally {
      d.cleanup();
    }
  }
});
