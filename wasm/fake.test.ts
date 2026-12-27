import { expect, test } from "bun:test";

import { fake, seed } from "./dist/fake.js";
import { Filter } from "./dist/index.js";

test("makes a value that its rule finds", () => {
  const key = fake("github-pat");
  const found = new Filter().find(key.text);
  expect(found).toContainEqual(expect.objectContaining({ rule: "github-pat", start: key.start, end: key.end }));
  expect(key.text.slice(key.start, key.end)).toBe(key.value);
});

test("makes the same value for the same seed only", () => {
  expect(fake("github-pat")).toEqual(fake("github-pat", seed()));
  expect(fake("github-pat").value).not.toBe(fake("github-pat", seed() + 1).value);
});

test("has a path only for a rule that needs one", () => {
  expect(fake("nuget-config-password").path).toBe("nuget.config");
  expect(fake("github-pat")).not.toHaveProperty("path");
});

test("refuses an unknown name and a seed that is none", () => {
  expect(() => fake("github-pta")).toThrow(RangeError);
  for (const wrong of [-1, 1.5, 2 ** 32, NaN]) expect(() => fake("github-pat", wrong)).toThrow(RangeError);
});
