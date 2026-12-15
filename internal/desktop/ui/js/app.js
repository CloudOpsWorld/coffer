// The desktop app page: a hash router over the screens (desktop spec §7).
import { el, clear } from "./dom.js";
import { setScope } from "./keys.js";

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

function route() {
  const [name, arg] = parse(location.hash);
  setScope(name);
  root.dataset.route = name;
  clear(root);
  const render = screens.get(name);
  if (render) render(root, arg);
  else root.append(el("p", { class: "empty" }, "coffer"));
}

if (document.body && !document.getElementById("fixture")) {
  document.body.append(root);
  addEventListener("hashchange", route);
  route();
}
