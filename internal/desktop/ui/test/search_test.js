import { test, assert, eq } from "./harness.js";
import { matches, filter } from "../js/search.js";

const item = {
  name: "GitHub",
  tags: ["Work", "dev"],
  fields: [
    { name: "username", kind: "text", level: "plain", value: "Octo@Example.com" },
    { name: "password", kind: "password", level: "secret" },
    { name: "pin", kind: "text", level: "locked" },
    { name: "key", kind: "file", level: "plain", file_name: "deploy.pem" },
  ],
};

test("search: name, tag and plain value, any case", () => {
  for (const q of ["git", "HUB", "work", "DEV", "octo@", "EXAMPLE.COM", ""]) {
    assert(matches(item, q), q);
  }
});

test("search: never secret, locked or file descriptors", () => {
  for (const q of ["password", "pin", "deploy", "pem", "secret", "locked", "username"]) {
    assert(!matches(item, q), q);
  }
});

test("search: filter keeps order", () => {
  const items = [{ name: "b1" }, { name: "a" }, { name: "b2" }, { name: "B3", tags: [] }];
  eq(filter(items, "b").map((i) => i.name).join(","), "b1,b2,B3");
});

test("search: 5,000 items filter within 16 ms", () => {
  const many = [];
  for (let i = 0; i < 5000; i++) {
    many.push({ name: "item " + i, tags: ["t" + (i % 50)], fields: [{ name: "u", kind: "text", level: "plain", value: "user" + i + "@example.com" }] });
  }
  filter(many, "warm");
  const t0 = performance.now();
  for (const q of ["i", "it", "ite", "item 4", "item 49", "item 499"]) filter(many, q);
  const per = (performance.now() - t0) / 6;
  assert(per <= 16, `${per.toFixed(2)} ms per keystroke`);
});
