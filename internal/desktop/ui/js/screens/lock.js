// The lock screen (desktop spec §7.1): the vault's name and a passphrase
// field. The passphrase goes to the agent as a secret argument and the
// field is emptied as soon as the agent answers, either way.
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall, secret } from "../bridge.js";

const noVaultText = "No vault yet. Create one with: coffer init";

// messages are shown when the agent's answer carries no text of its own.
const messages = {
  "wrong-passphrase": "Wrong passphrase.",
  "presence-unavailable": "The confirmation prompt could not be shown.",
  "locked-out": "Too many attempts. Try again later.",
  "device-unavailable": "The device key is not available.",
  busy: "The agent is busy. Try again.",
};

function baseName(p) {
  const s = String(p || "");
  const i = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
  return i < 0 ? s : s.slice(i + 1);
}

// renderLock draws the lock screen into root. opts.call is the bridge call
// (tests pass a fake); opts.onUnlocked runs once the vault is unlocked.
export function renderLock(root, opts = {}) {
  const call = opts.call || bridgeCall;
  const onUnlocked = opts.onUnlocked || (() => {});
  clear(root);
  const name = el("p", { class: "vault-name" });
  const box = el("div", { class: "lock-box" });
  const card = el("div", { class: "lock-card" },
    el("span", { class: "mark big", "aria-hidden": "true" }), el("h1", { class: "brand" }, "coffer"), name, box);
  // The brand's landscape: sky, two ranges and two hills (decoration).
  const horizon = el("div", { class: "horizon", "aria-hidden": "true" },
    el("span", { class: "ridge r1" }), el("span", { class: "ridge r2" }), el("span", { class: "ridge r3" }), el("span", { class: "ridge r4" }));
  const screen = el("main", { class: "lock-screen" }, horizon, card);
  root.append(screen);

  call("status").then(
    (st) => {
      const a = (st && st.agent) || {};
      if (a.unlocked) {
        onUnlocked();
        return;
      }
      if (a.no_vault) {
        box.append(el("p", { class: "no-vault" }, noVaultText));
        return;
      }
      name.append(isolate(baseName(a.vault)));
      box.append(form(call, onUnlocked));
    },
    (e) => {
      box.append(el("p", { class: "lock-error", role: "alert" }, (e && e.err) || "The agent is not reachable."));
    },
  );
}

function form(call, onUnlocked) {
  const input = el("input", {
    type: "password",
    class: "pass",
    "aria-label": "Passphrase",
    placeholder: "Passphrase",
    autocomplete: "off",
    spellcheck: "false",
  });
  const button = el("button", { type: "button", class: "unlock primary" }, "Unlock");
  const error = el("p", { class: "lock-error", role: "alert", hidden: true });
  const wrap = el("div", { class: "unlock-form" }, input, button, error);
  let busy = false;

  const setBusy = (on) => {
    busy = on;
    input.disabled = on;
    button.disabled = on;
    wrap.setAttribute("aria-busy", on ? "true" : "false");
  };

  const submit = () => {
    if (busy || input.value === "") return;
    const pass = secret(input.value);
    input.value = "";
    error.hidden = true;
    setBusy(true);
    call("unlock", { pass }).then(
      () => {
        setBusy(false);
        onUnlocked();
      },
      (e) => {
        setBusy(false);
        input.value = "";
        clear(error);
        error.append((e && e.err) || messages[e && e.code] || "Could not unlock.");
        error.hidden = false;
        input.focus();
      },
    );
  };

  button.addEventListener("click", submit);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submit();
    }
  });
  queueMicrotask(() => input.focus());
  return wrap;
}
