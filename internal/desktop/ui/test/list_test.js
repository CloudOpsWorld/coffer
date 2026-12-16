import { test, assert, eq, frame } from "./harness.js";
import { el, clear } from "../js/dom.js";
import { VirtualList } from "../js/list.js";

function fixture(height) {
  const f = document.getElementById("fixture");
  clear(f);
  const c = el("div", { class: "vlist" });
  c.style.height = height + "px";
  f.append(c);
  return c;
}

test("list: 5,000 rows create a bounded number of DOM rows", async () => {
  const c = fixture(400);
  const items = Array.from({ length: 5000 }, (_, i) => ({ name: "row " + i }));
  const l = new VirtualList(c, 28, (it) => el("span", {}, it.name));
  l.setItems(items);
  await frame();
  const max = Math.ceil(400 / 28) + 10;
  const rows = c.querySelectorAll(".vrow").length;
  assert(rows <= max, `${rows} rows, max ${max}`);
  c.scrollTop = 28 * 2500;
  c.dispatchEvent(new Event("scroll"));
  await frame();
  await frame();
  assert(c.querySelectorAll(".vrow").length <= max, "after scroll");
  assert(c.textContent.includes("row 2500"), "row 2500 not rendered after scrolling to it");
});

test("list: select marks one row and scrolls it into view", async () => {
  const c = fixture(200);
  const l = new VirtualList(c, 20, (it) => el("span", {}, it.name));
  l.setItems(Array.from({ length: 1000 }, (_, i) => ({ name: "r" + i })));
  l.select(700);
  await frame();
  await frame();
  const sel = c.querySelectorAll('[aria-selected="true"]');
  eq(sel.length, 1);
  eq(sel[0].textContent, "r700");
  assert(c.scrollTop > 0, "did not scroll");
});
