import { describe, expect, test } from "bun:test";

import { fake } from "./dist/fake.js";
import { type ErrorCode, Filter, SecretFilterError } from "./dist/index.js";

const filter = new Filter();
const { text: url, value: password } = fake("url-login");

function codeOf(run: () => unknown): ErrorCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof SecretFilterError) return error.code;
    throw error;
  }
}

describe("find", () => {
  test("returns ranges for String.slice", () => {
    const text = `\uFEFF한국어 😀 日本語\n${url}`;
    const found = filter.find(text);
    expect(found).toHaveLength(1);
    const { start, end, ...rest } = found[0]!;
    expect(text.slice(start, end)).toBe(password);
    expect(rest).toEqual({
      rule: "url-login",
      name: "Password in the address of a server",
      class: "key",
      origin: "secret-filter",
      line: 2,
    });
  });

  test("passes the options on", () => {
    expect(filter.find("the hunter", { literals: ["hunter"] })[0]).toMatchObject({
      rule: "literal",
      origin: "literal",
      start: 4,
    });
    const commented = `${url} # gitleaks:allow`;
    expect(filter.find(commented)).toHaveLength(1);
    expect(filter.find(commented, { honorAllowComments: true })).toEqual([]);
    expect(filter.find("", { path: "server.p12" })).toMatchObject([
      { rule: "pkcs12-file", origin: "gitleaks", start: 0, end: 0 },
    ]);
  });

  test("throws when the text was not checked", () => {
    expect(codeOf(() => filter.find(url, { timeLimitMs: 0 }))).toBe("TIME_LIMIT");
    expect(codeOf(() => filter.find(url, { literals: [""] }))).toBe("EMPTY_LITERAL");
    expect(codeOf(() => filter.find("a".repeat((32 << 20) + 1)))).toBe("INPUT_TOO_LARGE");
  });
});

describe("mask", () => {
  test("changes nothing but the secrets", () => {
    const text = `\uFEFF한국어 😀\n${url}\n日本語`;
    const masked = filter.mask(text, filter.find(text), (item) => `<${item.class} ${item.end - item.start} 가려짐>`);
    expect(masked).toBe(text.replace(password, `<key ${password.length} 가려짐>`));
  });

  test("throws when the findings belong to another text", () => {
    const found = filter.find(url);
    expect(codeOf(() => filter.mask("short", found, () => ""))).toBe("RANGE");
    expect(codeOf(() => filter.mask("😀".repeat(20), [{ ...found[0]!, start: 1 }], () => ""))).toBe("RANGE");
  });

  test("goes on after the replacement throws", () => {
    const found = filter.find(url);
    const fail = () => {
      throw new TypeError("from the caller");
    };
    expect(() => filter.mask(url, found, fail)).toThrow(TypeError);
    expect(filter.mask(url, found, () => "***")).toBe(url.replace(password, "***"));
  });
});

test("refuses a text that is not a string", () => {
  const found = filter.find(url);
  for (const value of [undefined, null, new TextEncoder().encode(url), { text: url }, [url]]) {
    const text = value as unknown as string;
    expect(() => filter.find(text)).toThrow(new TypeError("the text is not a string"));
    expect(() => filter.mask(text, found, () => "")).toThrow(new TypeError("the text is not a string"));
    expect(() => filter.mask(text, [], () => "")).toThrow(new TypeError("the text is not a string"));
  }
});

test("takes a configuration", () => {
  const own = new Filter(`
    [[rules]]
    id = "ticket"
    class = "guess"
    regex = '''\\bticket-[0-9]{4}\\b'''
    keywords = ["ticket-"]
  `);
  expect(own.find("see ticket-1234")).toMatchObject([{ rule: "ticket", class: "guess", origin: "config", start: 4 }]);
  expect(codeOf(() => new Filter("[[rules]"))).toBe("CONFIG");
});

test("lays configurations over each other", () => {
  const base = "[[rules]]\nid = 'ticket'\nregex = 'ticket-[0-9]{4}'";
  const user = "[extend]\npath = 'base.toml'\n[[allowlists]]\npaths = ['^docs$']\n[[rules]]\nid = 'ticket'\nregex = 'ticket-[0-9]{6}'";
  const layered = new Filter([base, user]);
  expect(layered.find(`ticket-1234 ticket-123456 ${url}`)).toMatchObject([{ rule: "ticket", start: 12 }]);
  expect([layered.excludesPath("docs"), layered.excludesPath("src")]).toEqual([true, false]);
  expect(codeOf(() => new Filter(user))).toBe("CONFIG");
  expect(new Filter([]).find(url)).toHaveLength(1);
  expect(() => new Filter([1] as unknown as string[])).toThrow(TypeError);
  expect(() => layered.excludesPath(undefined as unknown as string)).toThrow(TypeError);
});
