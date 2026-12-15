// A virtualised list: only the rows in view (plus a margin) exist in the
// DOM, positioned with transforms, so 5,000 items scroll at 60 fps.
import { el, clear } from "./dom.js";

const overscan = 5;

export class VirtualList {
  // container: a scrollable element of fixed height; render(item, index)
  // returns the row's content.
  constructor(container, rowHeight, render) {
    this.c = container;
    this.h = rowHeight;
    this.render = render;
    this.items = [];
    this.sel = -1;
    this.rows = [];
    this.frame = 0;
    this.c.classList.add("vlist");
    this.c.setAttribute("role", "listbox");
    this.spacer = el("div", { class: "vspacer" });
    this.c.append(this.spacer);
    this.c.addEventListener("scroll", () => this.schedule());
    if (typeof ResizeObserver === "function") new ResizeObserver(() => this.schedule()).observe(this.c);
  }

  setItems(items) {
    this.items = items;
    if (this.sel >= items.length) this.sel = items.length - 1;
    this.spacer.style.height = items.length * this.h + "px";
    this.draw();
  }

  // select marks row i and scrolls it into view.
  select(i) {
    if (this.items.length === 0) return;
    this.sel = Math.max(0, Math.min(i, this.items.length - 1));
    const top = this.sel * this.h;
    if (top < this.c.scrollTop) this.c.scrollTop = top;
    else if (top + this.h > this.c.scrollTop + this.c.clientHeight) this.c.scrollTop = top + this.h - this.c.clientHeight;
    this.draw();
  }

  selected() {
    return this.sel >= 0 ? this.items[this.sel] : undefined;
  }

  schedule() {
    if (this.frame) return;
    this.frame = requestAnimationFrame(() => {
      this.frame = 0;
      this.draw();
    });
  }

  draw() {
    const view = this.c.clientHeight;
    const want = Math.ceil(view / this.h) + 2 * overscan;
    while (this.rows.length < want) {
      const r = el("div", { class: "vrow", role: "option" });
      r.style.height = this.h + "px";
      this.c.append(r);
      this.rows.push(r);
    }
    while (this.rows.length > want) this.rows.pop().remove();
    const first = Math.max(0, Math.floor(this.c.scrollTop / this.h) - overscan);
    this.rows.forEach((r, k) => {
      const i = first + k;
      if (i >= this.items.length) {
        r.hidden = true;
        r.dataset.index = "";
        return;
      }
      r.hidden = false;
      r.style.transform = `translateY(${i * this.h}px)`;
      r.setAttribute("aria-selected", i === this.sel ? "true" : "false");
      if (r.dataset.index !== String(i) || r.item !== this.items[i]) {
        r.dataset.index = String(i);
        r.item = this.items[i];
        clear(r);
        r.append(this.render(this.items[i], i));
      }
    });
  }
}
