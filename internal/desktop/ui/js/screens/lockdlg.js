// The lock password dialog (desktop spec §7.2): asks for a locked field's
// password and runs the request with it. A wrong password shows the
// agent's text, empties the field and stays open; the request's other
// outcomes close it.
import { el, clear } from "../dom.js";
import { secret } from "../bridge.js";

// withLockPassword resolves with run(lock)'s answer, or null if the person
// cancels; run gets the password as a secret() argument.
export function withLockPassword(itemName, fieldName, run) {
  return new Promise((resolve, reject) => {
    const input = el("input", { type: "password", class: "pass", "aria-label": "Lock password", autocomplete: "off", spellcheck: "false" });
    const error = el("p", { class: "lock-error", role: "alert", hidden: true });
    const ok = el("button", { type: "button", class: "primary" }, "Unlock field");
    const cancel = el("button", { type: "button" }, "Cancel");
    const box = el("div", { class: "lockdlg-box", role: "dialog", "aria-modal": "true", "aria-label": "Lock password" },
      el("p", {}, "Enter the lock password for “", fieldName, "” of “", itemName, "”."),
      input, error, el("div", { class: "actions" }, cancel, ok));
    const overlay = el("div", { class: "lockdlg" }, box);
    let busy = false;
    const close = () => {
      input.value = "";
      overlay.remove();
    };
    const submit = () => {
      if (busy || input.value === "") return;
      const lock = secret(input.value);
      input.value = "";
      busy = true;
      ok.disabled = input.disabled = true;
      run(lock).then(
        (r) => {
          close();
          resolve(r);
        },
        (e) => {
          busy = false;
          ok.disabled = input.disabled = false;
          if (e && e.code === "wrong-lock-password") {
            clear(error);
            error.append((e && e.err) || "Wrong lock password.");
            error.hidden = false;
            input.focus();
            return;
          }
          close();
          reject(e);
        },
      );
    };
    ok.addEventListener("click", submit);
    cancel.addEventListener("click", () => {
      close();
      resolve(null);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation(); // not the list's Enter (copy) or Esc
        if (e.key === "Enter") submit();
        else cancel.click();
      }
    });
    document.body.append(overlay);
    input.focus();
  });
}
