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
