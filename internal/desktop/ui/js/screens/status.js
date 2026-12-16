// The status screen (desktop spec §7.4): the agent's state, the host's
// notes, Back up now, Lock now, and the screen-capture toggle.
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall } from "../bridge.js";
import { modal } from "./modal.js";

const captureWarning = "Screenshots and screen sharing will show coffer until you restart the app";
const captureAllowedNote = "screen capture is allowed until the app restarts";

export function renderStatus(root, opts = {}) {
  const call = opts.call || bridgeCall;
  clear(root);
  const body = el("div", { class: "status-body" });
  const msg = el("p", { class: "toast", role: "status" });
  root.append(el("section", { class: "status" }, el("h1", {}, "Status"), body, msg));
  const say = (...t) => {
    clear(msg);
    msg.append(...t);
  };
  const btn = (label, fn, cls) => {
    const b = el("button", { type: "button", class: cls || "small" }, label);
    b.addEventListener("click", fn);
    return b;
  };

  const load = () => call("status").then((st) => {
    const a = (st && st.agent) || {};
    const host = (st && st.host) || [];
    const rows = [
      ["Vault", a.vault ? isolate(a.vault) : "—"],
      ["State", a.no_vault ? "No vault yet" : a.unlocked ? "Unlocked" : "Locked"],
      ["Items", a.unlocked ? String(a.items || 0) : "—"],
      ["Locks after", a.idle_timeout || "—"],
      ["Device key", a.backend || "—"],
      ["Protection", a.protection ? a.protection + (a.weak ? " (weak)" : "") : "—"],
      ["Confirmations", a.presence || "—"],
      ["Rollback counter", a.counter || "—"],
      ["SSH agent", a.ssh ? isolate(a.ssh_endpoint || "on") : "off" + (a.ssh_off ? ": " + a.ssh_off : "")],
    ];
    if (a.upgrade) rows.push(["Upgrade", "the device key can move to hardware (coffer device upgrade)"]);
    if (a.counter_upgrade) rows.push(["Counter upgrade", a.counter_upgrade]);
    const lists = [["SSH cannot use", a.ssh_unavailable], ["Git cannot use", a.git_unavailable], ["Agent notes", a.notes], ["App notes", host]];
    clear(body);
    body.append(el("dl", { class: "status-list" }, rows.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]),
      lists.filter(([, l]) => l && l.length).map(([k, l]) => [el("dt", {}, k), el("dd", {}, el("ul", {}, l.map((n) => el("li", {}, isolate(n)))))])));
    const allowed = host.includes(captureAllowedNote);
    body.append(el("div", { class: "status-actions" },
      btn("Back up now", () => call("backup").then((r) => r && r.path ? say("Backup written to ", isolate(r.path)) : say("No backup written."),
        (e) => say((e && e.err) || "The backup failed."))),
      btn("Lock now", () => call("lock").then(() => say("Locked."), (e) => say((e && e.err) || "Could not lock."))),
      allowed
        ? btn("Block screen capture", () => call("capture", { excluded: true }).then(() => { say("Screen capture is blocked again."); load(); },
          (e) => say((e && e.err) || "Could not change screen capture.")))
        : btn("Allow screen capture…", () => modal("Allow screen capture", el("p", { class: "warn" }, captureWarning + "."), "Allow", (dlg) =>
          call("capture", { excluded: false }).then(() => {
            dlg.close();
            say(captureWarning + ".");
            load();
          }, (e) => dlg.error((e && e.err) || "Could not change screen capture."))))));
  }, (e) => {
    clear(body);
    body.append(el("p", { class: "lock-error" }, (e && e.err) || "The agent is not reachable."));
  });
  load();
  return { cleanup() {} };
}
