// The only module that creates nodes (desktop spec §8.2). Strings always
// become text nodes; there is no way here to parse markup, set an event
// attribute, an inline style, or a link target.
import { call } from "./bridge.js";

const forbiddenTags = new Set(["script", "iframe", "frame", "object", "embed", "style", "link", "meta", "base", "form", "img",
  "svg", "math", "template", "slot", "portal", "audio", "video", "source", "track", "a", "area"]);
const forbiddenAttrs = new Set(["style", "href", "src", "srcdoc", "srcset", "action", "formaction", "xlink:href", "data",
  "poster", "background", "ping", "is"]);

// el creates <tag> with attributes and children. children: Node, string
// (as text), number, or null/undefined/false (skipped); arrays flatten.
export function el(tag, attrs = {}, ...children) {
  const t = String(tag).toLowerCase();
  if (!/^[a-z][a-z0-9-]*$/.test(t) || forbiddenTags.has(t)) throw new Error("el: tag not allowed: " + tag);
  const n = document.createElement(t);
  for (const [k, v] of Object.entries(attrs || {})) {
    const key = k.toLowerCase();
    if (key.startsWith("on") || forbiddenAttrs.has(key)) throw new Error("el: attribute not allowed: " + k);
    if (v === null || v === undefined || v === false) continue;
    n.setAttribute(key, v === true ? "" : String(v));
  }
  append(n, children);
  return n;
}

function append(n, children) {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(n, c);
    else if (c instanceof Node) n.append(c);
    else n.append(document.createTextNode(String(c)));
  }
}

// clear removes every child of node.
export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

// isolate shows text the vault holds (names, tags, values) left-to-right
// in a bidi isolate, so control characters cannot reorder what is around
// it (e.g. U+202E turning "exe.png" into "gnp.exe").
export function isolate(text) {
  return el("bdi", { dir: "ltr", class: "iso" }, String(text));
}

// link is a button that asks the host to open url; never an <a href>.
export function link(text, url) {
  const b = el("button", { type: "button", class: "link", title: url }, isolate(text));
  b.addEventListener("click", () => {
    call("open-url", { url }).catch(() => {}); // the host refuses anything but http(s)
  });
  return b;
}
