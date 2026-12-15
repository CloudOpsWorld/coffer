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

// bind calls fn on combo in scope sc; it returns a function that removes
// the binding. fn returning false leaves the key's default action alone
// (e.g. Ctrl+C with text selected in a field).
export function bind(combo, fn, sc = "global") {
  const b = { combo: norm(combo), fn, scope: sc };
  bindings.push(b);
  return () => {
    const i = bindings.indexOf(b);
    if (i >= 0) bindings.splice(i, 1);
  };
}

export function setScope(sc) {
  scope = sc;
}

document.addEventListener("keydown", (e) => {
  const c = comboOf(e);
  // Plain printable keys belong to a text field being typed in.
  if (editable(e.target) && !e.ctrlKey && !e.altKey && !e.metaKey && e.key.length === 1) return;
  for (const b of bindings.slice()) {
    if (b.combo === c && (b.scope === "global" || b.scope === scope)) {
      if (b.fn(e) !== false) e.preventDefault();
    }
  }
});
