// The window's frame (desktop spec §7): a sidebar that stays while the
// screens change beside it — the brand, the item categories, the audit
// log, status and Lock now. Screens render into shell.main.
import { el, clear } from "./dom.js";
import { typeLabel } from "./format.js";

// category is the sidebar's chosen item type ("" = all), kept across
// screens so returning to the vault keeps it.
let category = "";
export const getCategory = () => category;

// renderShell draws the frame into root; nav: {vault(cat), audit(),
// status(), lock()}. It returns {main, setRoute(name), setCounts(map)}.
export function renderShell(root, nav) {
  const main = el("div", { class: "main" });
  const cats = el("div", { class: "cats", role: "list" });
  const link = (label, cls, onClick, extra) => {
    const b = el("button", { type: "button", class: "nav " + cls }, el("span", { class: "nav-label" }, label), extra || null);
    b.addEventListener("click", onClick);
    return b;
  };
  const all = link("All items", "all", () => pick(""), el("span", { class: "count" }));
  const audit = link("Audit log", "nav-audit", () => nav.audit());
  const status = link("Status", "nav-status", () => nav.status());
  const lock = link("Lock now", "lock-now", () => nav.lock(), el("span", { class: "kbd" }, "Ctrl+L"));
  const side = el("nav", { class: "sidebar", "aria-label": "coffer" },
    el("div", { class: "brandbar" }, el("span", { class: "mark", "aria-hidden": "true" }), el("span", { class: "wordmark" }, "coffer")),
    all, cats, el("div", { class: "grow" }), audit, status, lock);
  clear(root);
  root.append(el("div", { class: "shell" }, side, main));

  let route = "";
  function pick(t) {
    category = t;
    mark();
    nav.vault(t);
  }
  function mark() {
    const inVault = route === "vault" || route === "item";
    for (const b of side.querySelectorAll(".nav")) b.removeAttribute("aria-current");
    const cur = route === "audit" ? audit : route === "status" ? status
      : inVault ? (category ? cats.querySelector(`[data-type="${CSS.escape(category)}"]`) : all) : null;
    if (cur) cur.setAttribute("aria-current", "page");
  }
  return {
    main,
    setRoute(name) {
      route = name;
      mark();
    },
    setCounts(counts) {
      let total = 0;
      clear(cats);
      for (const [t, n] of Object.entries(counts).sort((a, b) => typeLabel(a[0]).localeCompare(typeLabel(b[0])))) {
        total += n;
        const b = link(typeLabel(t), "cat", () => pick(t), el("span", { class: "count" }, String(n)));
        b.dataset.type = t;
        cats.append(b);
      }
      all.querySelector(".count").textContent = String(total);
      if (category && !(category in counts)) category = "";
      mark();
    },
  };
}
