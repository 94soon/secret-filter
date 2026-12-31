import { expect, test } from "bun:test";

import { fake, seed } from "./dist/fake.js";
import { Filter } from "./dist/index.js";

test("makes a value that its rule finds", () => {
  // The text of the second one is not ASCII.
  for (const rule of ["github-pat", "generic-described-value"]) {
    const key = fake(rule);
    const found = new Filter().find(key.text, { nearby: true });
    expect(found).toContainEqual(expect.objectContaining({ rule, start: key.start, end: key.end }));
    expect(key.text.slice(key.start, key.end)).toBe(key.value);
  }
});

test("makes a value that masking takes away as a whole", () => {
  const filter = new Filter();
  for (const name of ["jwt-base64", "microsoft-teams-webhook"]) {
    const { value } = fake(name);
    const found = filter.find(`see ${value} there`).filter((item) => item.rule === name);
    expect(filter.mask(`see ${value} there`, found, () => "***")).toBe("see *** there");
  }
});

test("JSON in JSON in JSON stays JSON after masking", () => {
  const filter = new Filter();
  const wrap = (value: string) => JSON.stringify({ a: JSON.stringify({ b: JSON.stringify({ c: value }) }) });
  const text = wrap(fake("jwt-base64").value);
  const masked = filter.mask(text, filter.find(text), () => "***");
  expect(JSON.parse(JSON.parse(JSON.parse(masked).a).b)).toEqual({ c: "***" });
});

test("JSON stays JSON when a backslash follows the value", () => {
  const filter = new Filter();
  const text = JSON.stringify({ a: `${fake("jwt-base64").value}\\` });
  const masked = filter.mask(text, filter.find(text), () => "***");
  expect(JSON.parse(masked)).toEqual({ a: "***\\" });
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
