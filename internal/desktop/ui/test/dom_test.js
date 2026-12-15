import { test, assert, eq, throws } from "./harness.js";
import { el, clear, link, isolate } from "../js/dom.js";

test("dom: strings become text, never markup", () => {
  const d = el("div", {}, "<b>x</b>");
  eq(d.textContent, "<b>x</b>");
  eq(d.children.length, 0);
});

test("dom: on* attributes throw", () => {
  throws(() => el("a", { onclick: "go()" }));
  throws(() => el("a", { onClick: () => 1 }));
  throws(() => el("div", { ONMOUSEOVER: "x" }));
});

test("dom: style, href, src and srcdoc throw", () => {
  throws(() => el("div", { style: "color:red" }));
  throws(() => el("a", { href: "https://example.com/" }));
  throws(() => el("img", { src: "x" }));
  throws(() => el("iframe", { srcdoc: "<b>" }));
});

test("dom: dangerous tags throw", () => {
  for (const t of ["script", "iframe", "object", "embed", "style", "link", "meta", "base", "form", "img"]) {
    throws(() => el(t), t);
  }
});

test("dom: children nest, null is skipped", () => {
  const d = el("ul", { class: "x", "aria-label": "list" }, el("li", {}, "a"), null, el("li", {}, "b"));
  eq(d.children.length, 2);
  eq(d.className, "x");
  eq(d.getAttribute("aria-label"), "list");
});

test("dom: clear empties a node", () => {
  const d = el("div", {}, "a", el("span", {}, "b"));
  clear(d);
  eq(d.childNodes.length, 0);
});

test("dom: link is a button, never an anchor", () => {
  const b = link("help", "https://example.com/help");
  eq(b.tagName, "BUTTON");
  assert(!b.hasAttribute("href"), "has href");
  eq(b.textContent, "help");
});

test("dom: isolate wraps text in an ltr bidi isolate", () => {
  const s = isolate("‮gnp.exe");
  eq(s.getAttribute("dir"), "ltr");
  eq(s.textContent, "‮gnp.exe");
});
