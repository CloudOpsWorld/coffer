// One-use unlock requests (desktop spec §10): the agent holds an SSH or
// git request for a locked field of an item with app-unlock, and the app
// asks the person for the lock password. The answer goes to the agent,
// which decides; this page only passes it on. The dialog has its own
// overlay class, so a route change (closeDialogs) does not end it: only
// the person, the agent (unlock-ended) or the countdown do.
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall, events as bridgeEvents, secret } from "../bridge.js";

// renderUnlockRequests listens for unlock-request and unlock-ended events
// and shows one dialog per held request. opts: call and events (tests pass
// fakes), second (ms per second; tests), errorFor (ms an agent error stays
// before the dialog closes), armAfter (ms before Unlock and Enter work).
// It returns {cleanup}.
//
// The dialog comes up unasked, in front of whatever the person was typing:
// it never takes the focus from a field being typed in, Unlock and Enter
// do nothing until it is armed, and text typed before then is dropped, so
// keystrokes meant for something else are never sent as a lock password.
export function renderUnlockRequests(opts = {}) {
  const call = opts.call || bridgeCall;
  const events = opts.events || bridgeEvents;
  const second = opts.second ?? 1000;
  const errorFor = opts.errorFor ?? 3000;
  const armAfter = opts.armAfter ?? 1000;
  const open = new Map(); // request id -> close()

  function show(u) {
    if (!u || typeof u.id !== "string" || open.has(u.id)) return;
    const id = u.id;
    const ssh = u.channel !== "git";
    const name = el("span", { class: "item-name" }, isolate(u.item || "a locked item"));
    const input = el("input", { type: "password", class: "pass", "aria-label": "Lock password", autocomplete: "off", spellcheck: "false" });
    const error = el("p", { class: "unlockreq-error", role: "alert", hidden: true });
    const left = el("span", { class: "left" });
    const ok = el("button", { type: "button", class: "primary" }, "Unlock");
    const cancel = el("button", { type: "button" }, "Cancel");
    const chain = (Array.isArray(u.chain) ? u.chain : []).map((c, i) => [i ? " → " : "", isolate(c)]);
    const warn = [];
    if (u.forwarded) {
      warn.push(el("p", { class: "warn" }, "FORWARDED: this request comes through a forwarded SSH agent, from another machine."));
    }
    if (ssh && !u.host) {
      warn.push(el("p", { class: "warn" }, "Server: host unknown. The SSH client did not say which server this is for."));
    }
    const box = el("div", { class: "unlockreq-box", role: "alertdialog", "aria-modal": "true", "aria-label": "One-use unlock" },
      warn,
      el("h2", {}, ssh ? "SSH wants a locked key" : "git wants a locked credential"),
      el("p", {}, "Use “", isolate(u.field || ""), "” of “", name, "” once?"),
      chain.length ? el("p", { class: "chain" }, "Asked by: ", chain) : null,
      ssh && u.host ? el("p", { class: "host" }, "Server: ", isolate(u.host)) : null,
      el("p", { class: "meta" }, "Ends in ", left, "."),
      input, error, el("div", { class: "actions" }, cancel, ok));
    const overlay = el("div", { class: "unlockreq" }, box);
    let n = Math.max(1, u.seconds_left | 0);
    let tick = 0;
    let closeTimer = 0;
    let busy = false;
    let armed = false;
    let armTimer = 0;
    ok.disabled = true;
    const arm = () => {
      armed = true;
      input.value = ""; // typed before the person could see the dialog
      if (!busy) ok.disabled = false;
    };
    const close = () => {
      clearTimeout(tick);
      clearTimeout(closeTimer);
      clearTimeout(armTimer);
      input.value = "";
      overlay.remove();
      open.delete(id);
    };
    const count = () => {
      if (busy) return; // the answer is being checked: its result closes the dialog
      left.textContent = `${n} s`;
      if (n <= 0) {
        close();
        return;
      }
      n--;
      tick = setTimeout(count, second);
    };
    const submit = () => {
      if (busy || !armed || input.value === "") return;
      const lock = secret(input.value);
      input.value = "";
      busy = true;
      ok.disabled = cancel.disabled = input.disabled = true;
      clearTimeout(tick);
      call("unlock-once", { request: id, lock }).then(close, (e) => {
        clear(error);
        error.append((e && e.err) || "That did not work.");
        error.hidden = false;
        closeTimer = setTimeout(close, errorFor); // the request has ended: nothing to retry
      });
    };
    const refuse = () => {
      if (busy) return;
      close();
      call("unlock-cancel", { request: id }).catch(() => {}); // it may have ended already
    };
    ok.addEventListener("click", submit);
    cancel.addEventListener("click", refuse);
    overlay.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation(); // not the screen's own keys
        if (e.key === "Enter") submit();
        else refuse();
      }
    });
    // unlock-ended comes as soon as the agent stops waiting, before it has
    // checked an answer: while one is being checked, its result decides.
    open.set(id, (force) => {
      if (force || !busy) close();
    });
    count();
    const typing = document.activeElement && document.activeElement.matches("input, textarea, [contenteditable]");
    document.body.append(overlay);
    if (!typing) input.focus();
    if (armAfter > 0) armTimer = setTimeout(arm, armAfter);
    else arm();
    if (u.item) {
      call("show", { item: u.item }).then((it) => {
        if (it && it.name && open.has(id)) {
          clear(name);
          name.append(isolate(it.name));
        }
      }, () => {});
    }
  }

  const undo = [
    events.on("unlock-request", (m) => show(m && m.unlock)),
    events.on("unlock-ended", (m) => {
      const close = m && m.unlock && open.get(m.unlock.id);
      if (close) close();
    }),
  ];
  return {
    cleanup() {
      for (const u of undo.splice(0)) u();
      for (const close of [...open.values()]) close(true);
    },
  };
}
