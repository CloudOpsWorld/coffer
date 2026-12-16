// The desktop app page: a hash router over the screens (desktop spec §7).
import { el, clear } from "./dom.js";
import { setScope, bind } from "./keys.js";
import { renderShell, getCategory } from "./shell.js";
import { call, onEvent } from "./bridge.js";
import { renderLock } from "./screens/lock.js";
import { renderVault } from "./screens/vault.js";
import { renderEdit } from "./screens/edit.js";
import { renderHistory } from "./screens/history.js";
import { renderAudit } from "./screens/audit.js";
import { renderStatus } from "./screens/status.js";
import { renderQuick } from "./screens/quick.js";
import { closeDialogs } from "./screens/modal.js";
import { renderUnlockRequests } from "./screens/unlockreq.js";

const routes = ["lock", "vault", "item", "edit", "history", "audit", "status", "quick"];
const screens = new Map();

// register sets the function that renders route name into a container,
// given the route's argument (e.g. an item id).
export function register(name, render) {
  screens.set(name, render);
}

// parse splits "#item/<id>" into ["item", "<id>"].
export function parse(hash) {
  const h = String(hash || "").replace(/^#/, "");
  const i = h.indexOf("/");
  const name = i < 0 ? h : h.slice(0, i);
  const arg = i < 0 ? "" : decodeURIComponent(h.slice(i + 1));
  return routes.includes(name) ? [name, arg] : ["vault", ""];
}

export function go(name, arg = "") {
  location.hash = arg ? `${name}/${encodeURIComponent(arg)}` : name;
}

const root = el("div", { id: "app", class: "app" });

// Screens inside the window frame (sidebar); lock and quick stand alone.
const framed = new Set(["vault", "item", "edit", "history", "audit", "status"]);
let shell = null;
let current = null; // the shown screen's {cleanup}, if it returned one

function route() {
  const [name, arg] = parse(location.hash);
  if (current && current.cleanup) current.cleanup();
  current = null;
  closeDialogs();
  setScope(name);
  root.dataset.route = name;
  let into = root;
  if (framed.has(name)) {
    if (!shell) shell = renderShell(root, shellNav);
    shell.setRoute(name);
    into = shell.main;
  } else {
    shell = null;
  }
  clear(into);
  const render = screens.get(name);
  if (render) current = render(into, arg) || null;
  else into.append(el("p", { class: "empty" }, "coffer"));
}

const shellNav = {
  vault: (cat) => {
    if (parse(location.hash)[0] === "vault") route(); // same hash: redraw for the category
    else go("vault");
  },
  audit: () => go("audit"),
  status: () => go("status"),
  lock: () => call("lock").catch(() => {}),
};

register("lock", (root) => renderLock(root, { onUnlocked: () => go("vault") }));
const vaultNav = {
  onNew: () => go("edit", "new"),
  onEdit: (it) => go("edit", it.id),
  onHistory: (it) => go("history", it.id),
  onCounts: (c) => shell && shell.setCounts(c),
};
register("vault", (root) => renderVault(root, { ...vaultNav, category: getCategory() }));
register("item", (root, id) => {
  setScope("vault");
  return renderVault(root, { ...vaultNav, category: getCategory(), select: id });
});
register("history", (root, id) => renderHistory(root, id));
register("audit", (root) => renderAudit(root));
register("status", (root) => renderStatus(root));
register("quick", (root) => renderQuick(root));
register("edit", (root, id) => {
  const nav = { onDone: (m) => (m ? go("item", m.id) : go("vault")), onCancel: () => history.back() };
  if (id === "new" || id === "") return renderEdit(root, nav);
  let ed = null;
  call("show", { item: id }).then((item) => {
    if (parse(location.hash)[1] === id) ed = renderEdit(root, { ...nav, item });
  }, () => go("vault"));
  return { cleanup: () => ed && ed.cleanup() };
});

if (document.body && !document.getElementById("fixture")) {
  document.body.append(root);
  addEventListener("hashchange", route);
  onEvent("locked", () => go("lock"));
  // One-use unlock requests: the main page only (the host posts them
  // there alone); they outlive route changes.
  if (parse(location.hash)[0] !== "quick") renderUnlockRequests();
  bind("ctrl+l", () => (shell ? shellNav.lock() : false));
  onEvent("unlocked", () => {
    if (parse(location.hash)[0] === "lock") go("vault");
  });
  // A fresh page (first start, or after a lock ended the old one) asks
  // the agent where to start; anything but "unlocked" is the lock screen.
  if (!location.hash) {
    call("status").then(
      (st) => go(st && st.agent && st.agent.unlocked ? "vault" : "lock"),
      () => go("lock"),
    );
  } else {
    route();
  }
}
