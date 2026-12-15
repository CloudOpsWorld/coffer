import { test, assert, eq, frame, sleep } from "./harness.js";
import { el, clear } from "../js/dom.js";
import { VirtualList } from "../js/list.js";
import { itemRow, itemDetail } from "../js/item.js";

// TestUIInjection: hostile item data renders as text only.
const nasty = [
  "<img src=x onerror=\"window.__pwned=1\">",
  "<script>window.__pwned=2</script>",
  "‮gnp.exe",
];

const item = {
  id: "i1",
  name: nasty[0],
  type: "login",
  tags: [nasty[1], nasty[2]],
  fields: [
    { name: "username", kind: "text", level: "plain", value: nasty[1] },
    { name: "website", kind: "url", level: "plain", value: "javascript:alert(1)" },
    { name: "notes", kind: "multiline", level: "plain", value: nasty[0] + "\n" + nasty[2] },
    { name: "password", kind: "password", level: "secret" },
  ],
};

test("inject: hostile names, tags and values stay text", async () => {
  const f = document.getElementById("fixture");
  clear(f);
  const c = el("div", { class: "vlist" });
  c.style.height = "300px";
  f.append(c);
  const items = [item, { ...item, id: "i2", name: nasty[1] }, { ...item, id: "i3", name: nasty[2] }];
  new VirtualList(c, 28, itemRow).setItems(items);
  f.append(itemDetail(item));
  await frame();
  await sleep(100);
  eq(f.querySelectorAll("img, script, iframe, object, embed").length, 0, "elements from data");
  eq(window.__pwned, undefined, "a payload ran");
  assert(f.textContent.includes("<img src=x"), "name not shown as text");
});

test("inject: a url field opens only through the host", async () => {
  const f = document.getElementById("fixture");
  const b = [...f.querySelectorAll("button")].find((x) => x.textContent === "javascript:alert(1)");
  assert(b, "no button for the url field");
  const before = location.href;
  b.click();
  await sleep(300);
  eq(location.href, before, "navigated");
  eq(f.querySelectorAll("a[href]").length, 0, "an anchor with href");
});

test("inject: bidi text is isolated left-to-right", () => {
  const f = document.getElementById("fixture");
  const hits = [...f.querySelectorAll("*")].filter((e) => e.childElementCount === 0 && e.textContent.includes("‮"));
  assert(hits.length > 0, "bidi text not rendered");
  for (const h of hits) {
    const iso = h.closest('[dir="ltr"]');
    assert(iso, "no dir=ltr around: " + h.outerText);
    eq(getComputedStyle(iso).unicodeBidi, "isolate", "unicode-bidi");
  }
});
