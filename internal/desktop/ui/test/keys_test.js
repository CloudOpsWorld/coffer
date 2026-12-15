import { test, eq } from "./harness.js";
import { bind, setScope } from "../js/keys.js";

function press(key, mods = {}) {
  document.body.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true, ...mods }));
}

test("keys: scoped bindings fire only in their scope", () => {
  let global = 0;
  let vault = 0;
  bind("ctrl+shift+k", () => global++);
  bind("escape", () => vault++, "vault-test");
  setScope("detail-test");
  press("Escape");
  eq(vault, 0, "fired outside its scope");
  press("K", { ctrlKey: true, shiftKey: true });
  eq(global, 1, "global binding");
  setScope("vault-test");
  press("Escape");
  eq(vault, 1, "in scope");
  press("K", { ctrlKey: true, shiftKey: true });
  eq(global, 2, "global binding in another scope");
  setScope("global");
});

test("keys: bind returns an unbind, and a handler returning false keeps the default", () => {
  let n = 0;
  const off = bind("ctrl+shift+j", () => n++);
  press("J", { ctrlKey: true, shiftKey: true });
  off();
  press("J", { ctrlKey: true, shiftKey: true });
  eq(n, 1, "fired after unbind");
  const off2 = bind("ctrl+shift+h", () => false);
  const e = new KeyboardEvent("keydown", { key: "H", ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true });
  document.body.dispatchEvent(e);
  off2();
  eq(e.defaultPrevented, false, "default prevented though the handler declined");
});
