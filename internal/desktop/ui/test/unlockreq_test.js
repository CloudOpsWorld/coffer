import { test, assert, eq, sleep } from "./harness.js";
import { renderUnlockRequests } from "../js/screens/unlockreq.js";
import { closeDialogs } from "../js/screens/modal.js";
import { fakeBridge, fakeEvents, frames } from "./fake.js";

// TestUIUnlockRequest: the one-use unlock dialog (desktop spec §10).
const id = "0123456789abcdef0123456789abcdef";
const req = {
  id,
  item: "k1",
  field: "private-key",
  channel: "ssh",
  chain: ["C:\\Windows\\System32\\OpenSSH\\ssh.exe", "C:\\Program Files\\Git\\bin\\git.exe"],
  host: "SHA256:abcHOSTkey",
  forwarded: false,
  seconds_left: 60,
};

const answers = { show: { id: "k1", name: "deploy", type: "ssh-key" }, "unlock-once": null, "unlock-cancel": null };

async function open(r = req, ans = answers, opts = {}) {
  const fb = fakeBridge(ans);
  const ev = fakeEvents();
  const u = renderUnlockRequests({ call: fb.call, events: ev, armAfter: 0, ...opts });
  ev.fire("unlock-request", { unlock: r });
  await sleep(5);
  await frames(1);
  return { fb, ev, u };
}

function dlg() {
  return document.querySelector(".unlockreq");
}

function btn(label) {
  return [...dlg().querySelectorAll("button")].find((b) => b.textContent === label);
}

test("unlockreq: a request opens a dialog naming item, field, chain and host", async () => {
  const { fb, u } = await open();
  try {
    const d = dlg();
    assert(d, "no dialog");
    const t = d.textContent;
    for (const want of ["deploy", "private-key", "ssh.exe → C:\\Program Files\\Git\\bin\\git.exe", "SHA256:abcHOSTkey"]) {
      assert(t.includes(want), `dialog lacks ${JSON.stringify(want)}: ${JSON.stringify(t)}`);
    }
    assert(!t.includes("FORWARDED") && !t.toLowerCase().includes("host unknown"), "warning shown for a local bound request");
    eq(fb.count("show"), 1, "show calls");
    eq(JSON.stringify(fb.calls[0].args), JSON.stringify({ item: "k1" }), "show args");
    assert(d.querySelector("input[type=password]"), "no password field");
  } finally {
    u.cleanup();
  }
  eq(dlg(), null, "cleanup left the dialog");
});

test("unlockreq: FORWARDED and host unknown come first", async () => {
  for (const [r, word] of [[{ ...req, forwarded: true }, "FORWARDED"], [{ ...req, host: "" }, "host unknown"]]) {
    const { u } = await open(r);
    try {
      const first = dlg().querySelector(".unlockreq-box > .warn");
      assert(first, `no warning for ${word}`);
      assert(first.textContent.includes(word), `warning ${JSON.stringify(first.textContent)} lacks ${word}`);
      const kids = [...dlg().querySelector(".unlockreq-box").children];
      assert(kids.indexOf(first) <= 1, "the warning is not first");
    } finally {
      u.cleanup();
    }
  }
});

test("unlockreq: Unlock sends unlock-once with the base64 lock and empties the field", async () => {
  const { fb, u } = await open();
  try {
    const input = dlg().querySelector("input[type=password]");
    input.value = "orchid-tandem";
    btn("Unlock").click();
    eq(input.value, "", "field not emptied");
    await sleep(5);
    eq(fb.count("unlock-once"), 1, "unlock-once calls");
    const a = fb.calls.find((c) => c.action === "unlock-once").args;
    eq(a.request, id, "request");
    eq(a.lock, btoa("orchid-tandem"), "lock");
    eq(Object.keys(a).length, 2, "extra args");
    await frames(1);
    eq(dlg(), null, "dialog left open after success");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: Cancel and Esc send unlock-cancel", async () => {
  for (const how of ["button", "esc"]) {
    const { fb, u } = await open();
    try {
      if (how === "button") btn("Cancel").click();
      else {
        const input = dlg().querySelector("input[type=password]");
        input.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
      }
      await sleep(5);
      eq(fb.count("unlock-cancel"), 1, `${how}: unlock-cancel calls`);
      eq(JSON.stringify(fb.calls.find((c) => c.action === "unlock-cancel").args), JSON.stringify({ request: id }), "args");
      eq(fb.count("unlock-once"), 0, "unlock-once sent");
      eq(dlg(), null, `${how}: dialog left open`);
    } finally {
      u.cleanup();
    }
  }
});

test("unlockreq: unlock-ended closes it without a call", async () => {
  const { fb, ev, u } = await open();
  try {
    dlg().querySelector("input[type=password]").value = "typed";
    ev.fire("unlock-ended", { unlock: { id: "ffffffffffffffffffffffffffffffff" } });
    assert(dlg(), "another request's end closed it");
    const input = dlg().querySelector("input[type=password]");
    ev.fire("unlock-ended", { unlock: { id } });
    eq(dlg(), null, "not closed");
    eq(input.value, "", "typed password kept");
    eq(fb.calls.length, 1, "calls besides show");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: the countdown closes it at 0 without a call", async () => {
  const { fb, u } = await open({ ...req, seconds_left: 2 }, answers, { second: 20 });
  try {
    assert(dlg(), "no dialog");
    await sleep(120);
    eq(dlg(), null, "still open after the countdown");
    eq(fb.calls.length, 1, "calls besides show");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: a route change does not close it", async () => {
  const { u } = await open();
  try {
    closeDialogs();
    assert(dlg(), "closed by closeDialogs");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: an agent error is shown, then the dialog closes", async () => {
  const ans = { ...answers, "unlock-once": () => Promise.reject({ code: "wrong-lock-password", err: "wrong lock password" }) };
  const { u } = await open(req, ans, { errorFor: 60 });
  try {
    dlg().querySelector("input[type=password]").value = "nope";
    btn("Unlock").click();
    await sleep(10);
    await frames(1);
    assert(dlg(), "closed before showing the error");
    const e = dlg().querySelector(".unlockreq-error");
    assert(e && !e.hidden && e.textContent.includes("wrong lock password"), "error not shown");
    await sleep(150);
    eq(dlg(), null, "still open after the error");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: hostile chain, host and item name stay text", async () => {
  const nasty = "<img src=x onerror=\"window.__pwned=3\">";
  const r = { ...req, chain: [nasty, "‮gnp.exe"], host: "<b>h</b>" };
  const { u } = await open(r, { ...answers, show: { id: "k1", name: nasty } });
  try {
    await sleep(20);
    eq(dlg().querySelectorAll("img, b, script").length, 0, "markup parsed");
    assert(dlg().textContent.includes(nasty), "name not shown as text");
    assert(dlg().textContent.includes("<b>h</b>"), "host not shown as text");
    eq(window.__pwned, undefined, "script ran");
    assert(dlg().querySelectorAll("bdi").length >= 3, "untrusted text not isolated");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: Unlock and Enter wait until the dialog is armed; text typed before is dropped", async () => {
  const { fb, u } = await open(req, answers, { armAfter: 80 });
  try {
    const input = dlg().querySelector("input[type=password]");
    eq(btn("Unlock").disabled, true, "Unlock enabled at once");
    input.value = "typed-elsewhere";
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    btn("Unlock").click();
    await sleep(5);
    eq(fb.count("unlock-once"), 0, "sent before armed");
    await sleep(120);
    eq(input.value, "", "text typed before arming kept");
    eq(btn("Unlock").disabled, false, "Unlock not armed");
    input.value = "orchid";
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    await sleep(5);
    eq(fb.count("unlock-once"), 1, "not sent once armed");
  } finally {
    u.cleanup();
  }
});

test("unlockreq: it does not take the focus from a field being typed in", async () => {
  const f = document.getElementById("fixture");
  const other = document.createElement("input");
  f.append(other);
  other.focus();
  const { u } = await open();
  try {
    assert(dlg(), "no dialog");
    eq(document.activeElement, other, "focus moved");
  } finally {
    u.cleanup();
    other.remove();
  }
});

test("unlockreq: after Unlock, the agent's error is shown even when unlock-ended comes first", async () => {
  let reject;
  const ans = { ...answers, "unlock-once": () => new Promise((_, rj) => (reject = rj)) };
  const { ev, u } = await open({ ...req, seconds_left: 5 }, ans, { errorFor: 60, second: 10 });
  try {
    dlg().querySelector("input[type=password]").value = "nope";
    btn("Unlock").click();
    ev.fire("unlock-ended", { unlock: { id } }); // the agent ends the wait before it checks
    await sleep(80); // and the countdown runs out meanwhile
    assert(dlg(), "closed while the answer is being checked");
    reject({ code: "wrong-lock-password", err: "wrong lock password" });
    await sleep(5);
    const e = dlg() && dlg().querySelector(".unlockreq-error");
    assert(e && !e.hidden && e.textContent.includes("wrong lock password"), "error not shown");
    await sleep(120);
    eq(dlg(), null, "still open after the error");
  } finally {
    u.cleanup();
  }
});
