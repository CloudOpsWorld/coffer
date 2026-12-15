// A small in-page dialog: a title, a body, Cancel and one action. The
// action's handler gets the dialog; it closes it when done, or shows an
// error and leaves it open.
import { el, clear } from "../dom.js";

export function modal(title, body, okLabel, onOk, opts = {}) {
  const error = el("p", { class: "modal-error", role: "alert", hidden: true });
  const ok = el("button", { type: "button", class: opts.danger ? "danger" : "primary" }, okLabel);
  const cancel = el("button", { type: "button" }, "Cancel");
  const box = el("div", { class: "modal-box", role: "dialog", "aria-modal": "true", "aria-label": title },
    el("h2", {}, title), body, error, el("div", { class: "actions" }, cancel, ok));
  const overlay = el("div", { class: "modal" }, box);
  let busy = false;
  const ctl = {
    close() {
      for (const i of overlay.querySelectorAll("input")) i.value = "";
      overlay.remove();
    },
    error(text) {
      clear(error);
      error.append(text);
      error.hidden = false;
    },
  };
  ok.addEventListener("click", () => {
    if (busy) return;
    error.hidden = true;
    const r = onOk(ctl);
    if (r && typeof r.then === "function") {
      busy = ok.disabled = true;
      r.finally(() => {
        busy = ok.disabled = false;
      });
    }
  });
  cancel.addEventListener("click", () => {
    ctl.close();
    if (opts.onCancel) opts.onCancel();
  });
  overlay.addEventListener("keydown", (e) => {
    if (e.key === "Escape" || e.key === "Enter") {
      e.preventDefault();
      e.stopPropagation(); // not the screen's own keys
      (e.key === "Escape" ? cancel : ok).click();
    }
  });
  document.body.append(overlay);
  const first = overlay.querySelector("input");
  (first || ok).focus();
  return ctl;
}

// closeDialogs closes every open dialog and empties its fields (a lock
// password may be typed there): the router calls it on each route change.
export function closeDialogs() {
  for (const o of document.querySelectorAll(".modal, .lockdlg")) {
    for (const i of o.querySelectorAll("input, textarea")) i.value = "";
    o.remove();
  }
}
