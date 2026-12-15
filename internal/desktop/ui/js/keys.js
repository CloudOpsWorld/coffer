// Keyboard shortcuts with scopes: a binding fires in its scope, or always
// if its scope is "global".

const bindings = [];
let scope = "global";

function norm(combo) {
  const parts = String(combo).toLowerCase().split("+");
  const key = parts.pop();
  const mods = ["ctrl", "alt", "shift", "meta"].filter((m) => parts.includes(m));
  return [...mods, key].join("+");
}

function comboOf(e) {
  const mods = [];
  if (e.ctrlKey) mods.push("ctrl");
  if (e.altKey) mods.push("alt");
  if (e.shiftKey) mods.push("shift");
  if (e.metaKey) mods.push("meta");
  const key = e.key === " " ? "space" : String(e.key).toLowerCase();
  return [...mods, key].join("+");
}

function editable(t) {
  return t && (t.isContentEditable || /^(input|textarea|select)$/i.test(t.tagName));
}

export function bind(combo, fn, sc = "global") {
  bindings.push({ combo: norm(combo), fn, scope: sc });
}

export function setScope(sc) {
  scope = sc;
}

document.addEventListener("keydown", (e) => {
  const c = comboOf(e);
  // Plain printable keys belong to a text field being typed in.
  if (editable(e.target) && !e.ctrlKey && !e.altKey && !e.metaKey && e.key.length === 1) return;
  for (const b of bindings) {
    if (b.combo === c && (b.scope === "global" || b.scope === scope)) {
      e.preventDefault();
      b.fn(e);
    }
  }
});
