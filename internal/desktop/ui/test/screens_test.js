import { el, clear } from "../js/dom.js";
import { modal, closeDialogs } from "../js/screens/modal.js";
import { withLockPassword } from "../js/screens/lockdlg.js";
import { test, assert, eq, sleep } from "./harness.js";
import { renderHistory } from "../js/screens/history.js";
import { renderAudit } from "../js/screens/audit.js";
import { renderStatus } from "../js/screens/status.js";
import { fakeBridge } from "./fake.js";

const fixture = () => {
  const f = document.getElementById("fixture");
  clear(f);
  return f;
};
const click = (root, label) => {
  const b = [...root.querySelectorAll("button")].find((x) => x.textContent === label);
  assert(b, "no button " + label + " in " + root.textContent);
  b.click();
};

const history = {
  item_id: "i1",
  records: [
    { source: "audit.log.before-restore-20261201", time: "2026-11-30T10:00:00Z", event: { kind: "put", item: "github", requester: "C:\\coffer.exe", keyed: true } },
    { source: "audit.log", time: "2026-12-01T09:00:00Z", gap: "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from" },
    { source: "audit.log", time: "2026-12-02T09:00:00Z", unverified: true, sealed: true, event: { kind: "denied", item: "github", decision: "locked", keyed: false } },
    { source: "audit.log", time: "2026-12-03T09:00:00Z", event: { kind: "reveal", item: "github", field: "password", action: "copy", keyed: true } },
  ],
};

test("history: gap markers, unverified events and side logs are shown as such", async () => {
  const f = fixture();
  const fb = fakeBridge({ history });
  const s = renderHistory(f, "i1", { call: fb.call });
  await sleep(5);
  try {
    eq(fb.calls[0].args.item, "i1", "history item");
    const gaps = f.querySelectorAll(".hist-row.gap");
    eq(gaps.length, 1, "gap rows");
    assert(gaps[0].textContent.includes("log started fresh at a restore"), "gap reason: " + gaps[0].textContent);
    const unv = [...f.querySelectorAll(".hist-row")].filter((r) => r.textContent.includes("unverified"));
    eq(unv.length, 1, "unverified rows");
    assert(unv[0].textContent.includes("denied"), "the unverified row is the denied event");
    assert(f.textContent.includes("audit.log.before-restore-20261201"), "side log not named");
    const plain = [...f.querySelectorAll(".hist-row")].filter((r) => r.textContent.includes("password"));
    eq(plain.length, 1, "the reveal row");
    assert(!plain[0].textContent.includes("unverified"), "a keyed event marked unverified");
  } finally {
    s && s.cleanup && s.cleanup();
  }
});

test("audit: a tampered report shows the detail", async () => {
  const f = fixture();
  const fb = fakeBridge({
    "audit-verify": () => Promise.reject({ code: "audit-tampered", err: "audit log tampered: entry 41 MAC mismatch" }),
    "audit-show": [],
  });
  renderAudit(f, { call: fb.call });
  await sleep(5);
  const v = f.querySelector(".verify");
  assert(v.classList.contains("bad"), "not marked bad");
  assert(v.textContent.includes("entry 41 MAC mismatch"), "detail missing: " + v.textContent);
});

test("audit: verified, the newest 200 events, filterable by text", async () => {
  const f = fixture();
  const evs = [];
  for (let i = 0; i < 5; i++) evs.push({ seq: i + 1, time: "2026-12-0" + (i + 1) + "T09:00:00Z", kind: i % 2 ? "reveal" : "put", item: "item" + i, keyed: true });
  const fb = fakeBridge({ "audit-verify": { Entries: 5 }, "audit-show": evs });
  renderAudit(f, { call: fb.call });
  await sleep(5);
  eq(fb.calls.find((c) => c.action === "audit-show").args.last, 200, "audit-show last");
  assert(f.querySelector(".verify").textContent.includes("5 entries"), "verified count: " + f.querySelector(".verify").textContent);
  eq(f.querySelectorAll(".audit-row").length, 5, "rows");
  const q = f.querySelector("input.audit-filter");
  q.value = "item3";
  q.dispatchEvent(new Event("input", { bubbles: true }));
  const shown = [...f.querySelectorAll(".audit-row")].filter((r) => !r.hidden);
  eq(shown.length, 1, "filtered rows");
  assert(shown[0].textContent.includes("item3"), "filtered row");
});

const status = {
  agent: { unlocked: true, vault: "C:\\x\\vault.coffer", items: 12, idle_timeout: "15m0s", backend: "windows-hello, hardware", presence: "windows-hello", counter: "dpapi (software)", ssh: true, ssh_endpoint: "\\\\.\\pipe\\openssh-ssh-agent", protection: "hardware", git_unavailable: ["deploy: password is locked"] },
  host: ["the shortcut is used by another program; quick access is in the tray menu"],
};

test("status: the agent's state, the host's notes, backup and lock", async () => {
  const f = fixture();
  const fb = fakeBridge({ status, backup: { path: "C:\\b\\coffer-backup.coffer" }, lock: {} });
  renderStatus(f, { call: fb.call });
  await sleep(5);
  for (const s of ["vault.coffer", "12", "15m0s", "windows-hello, hardware", "dpapi (software)", "deploy: password is locked", "quick access is in the tray menu"]) {
    assert(f.textContent.includes(s), "missing " + s);
  }
  click(f, "Back up now");
  await sleep(5);
  eq(fb.count("backup"), 1, "backup calls");
  assert(f.textContent.includes("coffer-backup.coffer"), "backup path not shown");
  click(f, "Lock now");
  await sleep(5);
  eq(fb.count("lock"), 1, "lock calls");
});

test("status: the capture toggle sends excluded:false and warns", async () => {
  const f = fixture();
  const fb = fakeBridge({ status, capture: {} });
  renderStatus(f, { call: fb.call });
  await sleep(5);
  click(f, "Allow screen capture…");
  const dlg = document.querySelector(".modal");
  assert(dlg, "no confirmation");
  assert(dlg.textContent.includes("Screenshots and screen sharing will show coffer until you restart the app"), "warning missing");
  click(dlg, "Allow");
  await sleep(5);
  const c = fb.calls.find((x) => x.action === "capture");
  assert(c, "capture not called");
  eq(c.args.excluded, false, "excluded");
  assert(f.textContent.includes("Screenshots and screen sharing will show coffer until you restart the app"), "warning not shown after");
  document.querySelectorAll(".modal").forEach((n) => n.remove());
});

test("dialogs: a route change closes them and empties their fields", async () => {
  const typed = el("input", { type: "password", class: "pass" });
  modal("Set lock password", typed, "Set", () => {});
  typed.value = "hunter2-hunter2";
  withLockPassword("GitHub", "password", () => new Promise(() => {}));
  const lp = document.querySelector(".lockdlg input");
  lp.value = "lock-pass";
  eq(document.querySelectorAll(".modal, .lockdlg").length, 2, "dialogs open");
  closeDialogs();
  eq(document.querySelectorAll(".modal, .lockdlg").length, 0, "dialogs left open");
  eq(typed.value + lp.value, "", "typed values kept");
});
