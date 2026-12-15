// An item's detail (desktop spec §7.2): plain values as text, secret and
// locked values masked with Copy and Reveal, TOTP codes, file fields.
// A revealed value hides after 30 s, when the window loses focus, and on
// a lock; hiding empties the node and drops the value.
import { el, clear, isolate, link } from "../dom.js";
import { call as bridgeCall, events as bridgeEvents } from "../bridge.js";
import { typeLabel, size } from "../format.js";
import { withLockPassword } from "./lockdlg.js";
import { tile } from "../item.js";

const mask = "••••••••";

// appUnlockChannel names what may ask for a one-use unlock of item through
// the app (desktop spec §10): "SSH" for an ssh-key whose private key is
// locked, "git" for a login or api-token whose password or token is; ""
// for any other item. The agent decides; this only offers the toggle.
export function appUnlockChannel(item) {
  const field = { "ssh-key": "private-key", login: "password", "api-token": "token" }[item.type];
  const f = field && (item.fields || []).find((x) => x.name === field);
  if (!f || f.level !== "locked") return "";
  return item.type === "ssh-key" ? "SSH" : "git";
}

// fieldRequest runs action on item's field f, asking for the lock password
// first when f is locked. It resolves null if the person cancels.
export function fieldRequest(call, item, f, action) {
  const args = { item: item.id, field: f.name };
  if (f.level === "locked") return withLockPassword(item.name, f.name, (lock) => call(action, { ...args, lock }));
  return call(action, args);
}

// renderDetail draws item into root. opts: call and events (tests pass
// fakes), hideAfter (ms a reveal stays), second (ms per second, for
// tests), hasFocus (whether the window is in front; tests). It returns {cleanup, copy(field), notify(text)}.
export function renderDetail(root, item, opts = {}) {
  const call = opts.call || bridgeCall;
  const events = opts.events || bridgeEvents;
  const hideAfter = opts.hideAfter ?? 30000;
  const second = opts.second ?? 1000;
  const hasFocus = opts.hasFocus || (() => document.hasFocus());
  const undo = [];
  const hiders = new Set();
  const later = (fn, ms) => {
    const t = setTimeout(fn, ms);
    undo.push(() => clearTimeout(t));
    return t;
  };
  const toast = el("p", { class: "toast", role: "status" });
  let toastTimer = 0;
  const notify = (text, kind = "info") => {
    clear(toast);
    toast.append(text);
    toast.dataset.kind = kind;
    toast.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.classList.remove("on");
      clear(toast);
    }, 4000);
  };
  undo.push(() => clearTimeout(toastTimer));
  const failed = (e) => {
    if (e && e.code !== "locked") notify((e && e.err) || "That did not work.", "err");
  };

  const copy = (f) =>
    fieldRequest(call, item, f, "copy").then((r) => {
      if (!r) return;
      notify(`Copied, clears in ${r.clearsIn ?? 30} s`, "ok");
      const rowEl = root.querySelector(`[data-field="${CSS.escape(f.name)}"]`);
      if (rowEl) {
        rowEl.classList.remove("copied");
        void rowEl.offsetWidth; // restart the flash
        rowEl.classList.add("copied");
        later(() => rowEl.classList.remove("copied"), 900);
      }
    }, failed);

  const hideAll = () => {
    for (const h of [...hiders]) h();
  };
  const onBlur = () => hideAll();
  addEventListener("blur", onBlur);
  undo.push(() => removeEventListener("blur", onBlur));
  undo.push(events.on("locked", hideAll));
  undo.push(hideAll);

  const row = (f, value, ...actions) =>
    el("div", { class: "field", "data-field": f.name },
      el("span", { class: "fname" }, isolate(f.name)),
      el("span", { class: "fvalue" }, value),
      el("span", { class: "factions" }, actions));
  const btn = (label, fn) => {
    const b = el("button", { type: "button", class: "small" }, label);
    b.addEventListener("click", fn);
    return b;
  };

  function secretRow(f) {
    const value = el("span", { class: "hidden-value" }, mask);
    const revealBtn = btn("Reveal", () => (shown ? hide() : reveal()));
    let shown = false;
    let timer = 0;
    const hide = () => {
      clearTimeout(timer);
      value.textContent = "";
      value.append(mask);
      value.className = "hidden-value";
      shown = false;
      revealBtn.textContent = "Reveal";
      hiders.delete(hide);
    };
    const reveal = () =>
      fieldRequest(call, item, f, "reveal").then((r) => {
        if (!r) return;
        value.textContent = r.value; // text, never markup
        value.className = "revealed";
        shown = true;
        revealBtn.textContent = "Hide";
        hiders.add(hide);
        clearTimeout(timer);
        timer = later(hide, hideAfter);
      }, failed);
    return row(f, value, btn("Copy", () => copy(f)), revealBtn);
  }

  const maxRenewals = 10;
  function totpRow(f) {
    const value = el("span", { class: "totp" });
    const auto = f.level === "plain";
    const show = btn("Show code", () => {
      renewals = 0;
      fetch();
    });
    let tick = 0;
    let renewals = 0; // a renewal is a use: it keeps the vault from idle-locking
    const stop = () => {
      clearTimeout(tick);
      clear(value);
    };
    undo.push(stop);
    const fetch = () =>
      fieldRequest(call, item, f, "totp").then((r) => {
        if (!r) return;
        stop();
        show.hidden = true;
        const code = el("span", { class: "code" }, r.code);
        const left = el("span", { class: "left" });
        value.append(code, " ", left);
        let n = Math.max(1, r.secondsLeft | 0);
        const count = () => {
          left.textContent = `${n} s`;
          if (n <= 0) {
            stop();
            // A plain seed shows the next code by itself, while the window
            // is in front and for at most maxRenewals periods; otherwise,
            // and for a protected seed, the code is asked for again.
            if (auto && renewals < maxRenewals && hasFocus()) {
              renewals++;
              fetch();
            } else show.hidden = false;
            return;
          }
          n--;
          tick = setTimeout(count, second);
        };
        count();
      }, failed);
    if (auto) {
      show.hidden = true;
      fetch();
    }
    return row(f, value, btn("Copy", () => copy(f)), show);
  }

  function fieldEl(f) {
    if (f.kind === "file") {
      return row(f, el("span", { class: "file" }, isolate(f.file_name || "file"), f.size ? " · " + size(f.size) : ""),
        btn("Save…", () => fieldRequest(call, item, f, "save-file").then((r) => r && r.saved && notify("Saved."), failed)));
    }
    if (f.kind === "totp") return totpRow(f);
    if (f.level !== "plain") return secretRow(f);
    const v = f.kind === "url" && f.value ? link(f.value, f.value) : el("span", { class: "value" }, isolate(f.value || ""));
    return row(f, v, btn("Copy", () => copy(f)));
  }

  function appUnlockToggle() {
    const channel = appUnlockChannel(item);
    if (!channel) return null;
    const box = el("input", { type: "checkbox", checked: !!item.app_unlock });
    box.addEventListener("change", () => {
      const on = box.checked;
      box.disabled = true;
      call("app-unlock", { item: item.id, on }).then(
        () => {
          item.app_unlock = on;
          notify(on ? `One-use unlock for ${channel} is on.` : `One-use unlock for ${channel} is off.`, "ok");
        },
        (e) => {
          box.checked = !on;
          failed(e);
        },
      ).finally(() => {
        box.disabled = false;
      });
    });
    return el("label", { class: "appunlock" }, box, `Allow one-use unlock for ${channel}`,
      el("span", { class: "meta" }, ` (asks here for the lock password each time ${channel} needs it)`));
  }

  clear(root);
  const tags = (item.tags || []).map((t) => el("span", { class: "tag" }, isolate(t)));
  root.append(el("section", { class: "detail" },
    el("div", { class: "detail-head" }, tile(item), el("h1", {}, isolate(item.name)),
      el("span", { class: "factions" }, opts.onHistory ? btn("History", () => opts.onHistory(item)) : null,
        opts.onEdit ? btn("Edit", () => opts.onEdit(item)) : null)),
    el("p", { class: "meta" }, typeLabel(item.type), item.locked ? " · 🔒 lock password" : "", tags.length ? " · " : "", tags),
    el("div", { class: "fields" }, (item.fields || []).map(fieldEl)),
    appUnlockToggle(),
    toast));

  return {
    copy,
    notify,
    cleanup() {
      for (const u of undo.splice(0)) u();
    },
  };
}
