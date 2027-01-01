import { describe, expect, test } from "bun:test";

import { fake } from "./dist/fake.js";
import { type ErrorCode, Filter, SecretFilterError } from "./dist/index.js";
import ruleFiles from "./dist/rule-file-examples.json" with { type: "json" };

const filter = new Filter();
const { text: url, value: password } = fake("url-login");

function errorOf(run: () => unknown): SecretFilterError | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof SecretFilterError) return error;
    throw error;
  }
}

const codeOf = (run: () => unknown): ErrorCode | undefined => errorOf(run)?.code;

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

  test("names the vendor of a key", () => {
    expect(filter.find(fake("short-openai-key").text)[0]).toMatchObject({ vendor: "OpenAI" });
    expect(filter.find(url)[0]).not.toHaveProperty("vendor");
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
    const { text: below } = fake("next-line-value");
    const rules = (nearby: boolean) => filter.find(below, { nearby }).map(({ rule }) => rule);
    expect(rules(false)).not.toContain("next-line-value");
    expect(rules(true)).toContain("next-line-value");
    const setting = "API_TOKEN=/run/secrets/api-token";
    expect(filter.find(setting)).toHaveLength(1);
    expect(filter.find(setting, { skipNonSecrets: "" })).toEqual([]);
    const { value } = fake("strong-password");
    const repeated = `password: ${value}\n\nused ${value} again`;
    const places = (copies: boolean) => new Set(filter.find(repeated, { copies }).map(({ start }) => start));
    expect(places(false)).toEqual(new Set([10]));
    expect(places(true)).toEqual(new Set([10, repeated.lastIndexOf(value)]));
    expect(filter.find("", { path: "server.p12" })).toMatchObject([
      { rule: "pkcs12-file", origin: "gitleaks", start: 0, end: 0 },
    ]);
  });

  test("reads the clock of the caller", () => {
    // The process stands still for a minute between two looks at the clock.
    let time = 0;
    const withPauses = () => (time += 60_000);
    expect(codeOf(() => filter.find(url, { now: withPauses }))).toBe("TIME_LIMIT");
    expect(filter.find(url, { now: () => 5, timeLimitMs: 0 })).toHaveLength(1);
    expect(filter.timeRules(url, { now: withPauses })[0]).toMatchObject({ error: "TIME_LIMIT" });
    // The next call has its own clock again.
    expect(filter.find(url)).toHaveLength(1);
    expect(codeOf(() => filter.find(url, { timeLimitMs: 0 }))).toBe("TIME_LIMIT");
  });

  test("throws when the text was not checked", () => {
    expect(codeOf(() => filter.find(url, { timeLimitMs: 0 }))).toBe("TIME_LIMIT");
    expect(codeOf(() => filter.find(url, { literals: [""] }))).toBe("EMPTY_LITERAL");
    expect(codeOf(() => filter.find("a".repeat((32 << 20) + 1)))).toBe("INPUT_TOO_LARGE");
  });
});

test("leads from a value of a variable to its names", () => {
  const { value } = fake("strong-password");
  const spaced = ` ${value}\n`;
  const variables = { DB_PASSWORD: value, API_TOKEN: "disabled", UNSET_TOKEN: undefined, STRIPE_KEY: spaced };
  const secrets = Filter.secretValues(variables);
  expect(secrets.map((secret) => secret.name)).toEqual(["DB_PASSWORD", "STRIPE_KEY"]);
  expect(secrets.every((secret) => secret.value === value)).toBe(true);

  const literals = secrets.map((secret) => secret.value);
  const found = filter.find(`한국어 ${value} ${url}`, { literals });
  expect(found.map((item) => item.literals)).toEqual([[0, 1], undefined]);
  expect(filter.mask(`한국어 ${value}`, found.slice(0, 1), (item) => `<${item.literals}>`)).toBe("한국어 <0,1>");
});

describe("mask", () => {
  test("changes nothing but the secrets", () => {
    const text = `\uFEFF한국어 😀\n${url}\n日本語`;
    const masked = filter.mask(text, filter.find(text), (item) => `<${item.class} ${item.end - item.start} 가려짐>`);
    expect(masked).toBe(text.replace(password, `<key ${password.length} 가려짐>`));
  });

  test("replaces each range of a text with characters of every width", () => {
    const { rule, name, class: kind, origin } = filter.find(url)[0]!;
    const characters = [..."aé한😀\n"];
    const random = (count: number) => Math.floor(Math.random() * count);
    for (let round = 0; round < 200; round++) {
      let [text, expected] = ["", ""];
      const found = [];
      for (let i = random(40); i >= 0; i--) {
        const piece = Array.from({ length: 1 + random(5) }, () => characters[random(5)]).join("");
        const [start, end] = [text.length, text.length + piece.length];
        const hidden = random(2) === 0;
        if (hidden) found.push({ rule, name, class: kind, origin, start, end, line: 1 });
        text += piece;
        expected += hidden ? `<${start} ${end}>` : piece;
      }
      found.sort(() => Math.random() - 0.5);
      expect(filter.mask(text, found, (item) => `<${item.start} ${item.end}>`)).toBe(expected);
    }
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

test("refuses literals that are not strings, without showing them", () => {
  const { value } = fake("strong-password");
  const secrets = Filter.secretValues({ DB_PASSWORD: value });
  expect(secrets).toHaveLength(1);
  for (const wrong of [secrets, [value, undefined], new Array(1), value, null]) {
    const options = { literals: wrong as unknown as string[] };
    const error = new TypeError("the literals are not a list of strings");
    expect(() => filter.find(url, options)).toThrow(error);
    expect(() => filter.timeRules(url, options)).toThrow(error);
  }
});

test("picks names with a number or in the plural, and no default values", () => {
  const { value } = fake("strong-password");
  const variables = { DB_PASSWORD2: value, AWS_CREDENTIALS: value, MONKEYS: value };
  const names = Filter.secretValues(variables).map((secret) => secret.name);
  expect(names).toEqual(["DB_PASSWORD2", "AWS_CREDENTIALS"]);
  const isPicked = (value: string) => Filter.secretValues({ DB_PASSWORD: value }).length === 1;
  for (const word of ["minioadmin", "ubuntu-latest"]) {
    expect(isPicked(word)).toBe(false);
    expect(isPicked(word + value)).toBe(true);
  }
});

test("judges the names of files as the crate does", async () => {
  const file = Bun.file(new URL("../secret-files/examples.toml", import.meta.url));
  const { paths } = Bun.TOML.parse(await file.text()) as {
    paths: { path: string; id?: string; is_sample?: boolean; even_committed?: boolean }[];
  };
  expect(paths.length).toBeGreaterThan(60);
  for (const { path, id = null, is_sample: isSample = false, even_committed: evenCommitted = false } of paths) {
    const pattern = expect.any(String);
    expect({ path, found: Filter.judgeFileName(path) }).toEqual({
      path,
      found: id === null ? null : { id, pattern, isSample, evenCommitted },
    });
  }
  expect(Filter.judgeFileName("한국어 😀/\uD83D.pem")?.pattern).toBe("*.pem");
  expect(() => Filter.judgeFileName(undefined as unknown as string)).toThrow(TypeError);
});

test("reads a surrogate without its partner as U+FFFD", () => {
  const rule = (name: string) => `[[rules]]\nid = "ticket"\ndescription = "${name}"\nregex = 'ticket-[0-9]{4}'\n`;
  const text = "\uD83D ticket-1234 \uDE00";
  for (const own of [
    new Filter({ ruleFile: `version = 1\n${rule("\uD83D 😀 \uDE00")}` }),
    new Filter(rule("\uD83D 😀 \uDE00")),
    new Filter([rule("\uD83D 😀 \uDE00")]),
  ]) {
    const found = own.find(text);
    expect(found).toMatchObject([{ name: "\uFFFD 😀 \uFFFD", start: 2 }]);
    const names = found.map((item) => ({ ...item, name: "\uD83D" }));
    expect(own.mask(text, names, (item) => `<${item.name}>`)).toBe("\uFFFD <\uFFFD> \uFFFD");
  }
  expect(filter.find(text, { path: "\uD83D", literals: ["1234 \uDE00"] })).toMatchObject([{ start: 9, end: 15 }]);
  // The six characters of an escape are not a surrogate.
  expect(filter.find("a \\ud83d b", { literals: ["\\ud83d"] })).toMatchObject([{ start: 2, end: 8 }]);
});

test("does not split a character", () => {
  const empty = new Filter(["[[rules]]\nid = 'x'\nregex = 'a*'\n"]).find("é😀");
  expect(empty.map(({ start, end }) => [start, end])).toEqual([[0, 0], [1, 1], [3, 3]]);
  const bytes = new Filter({ ruleFile: "version = 1\n[[rules]]\nid = 'x'\nregex = '(?-u:.)'\n" });
  const found = bytes.find("é한a");
  expect(found.map(({ start, end }) => [start, end])).toEqual([[0, 1], [1, 2], [2, 3]]);
  expect(bytes.mask("é한a", found, () => "*")).toBe("***");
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

describe("a rule file", () => {
  test.each(ruleFiles.examples)("$name", ({ file, issues, texts }) => {
    if (issues) {
      const error = errorOf(() => new Filter({ ruleFile: file }));
      expect(error).toMatchObject({ code: "RULE_FILE", issues });
      return;
    }
    const company = new Filter({ ruleFile: file });
    for (const { path, text, found } of texts!) {
      const actual = company.find(text, { path }).map(({ start, end, ...rest }) => ({
        ...rest,
        value: text.slice(start, end),
      }));
      expect(actual).toEqual(found.map((item) => ({ ...item, origin: "rule-file" }) as (typeof actual)[number]));
    }
  });

  test("adds to the built-in rules", () => {
    const company = new Filter({
      ruleFile: `
        version = 1
        [[rules]]
        id = "customer-number"
        description = "Customer number"
        regex = 'CUST-[0-9]{6}'
        class = "personal"
      `,
    });
    const text = `고객 CUST-123456 ${url}`;
    const found = [...filter.find(text), ...company.find(text)];
    const masked = filter.mask(text, found, (item) => `<${item.class} ${item.origin} ${item.name}>`);
    expect(masked).toStartWith("고객 <personal rule-file Customer number> https://deploy:<key secret-filter ");
  });

  test("names the rules that are slow or find too much", () => {
    const company = new Filter({
      ruleFile: `
        version = 1
        rules = [
          { id = "quick", regex = 'CUST-[0-9]{6}' },
          { id = "slow", regex = '.{0,400}#' },
          { id = "wide", regex = '[a-z]' },
        ]
      `,
    });
    const times = company.timeRules("the quick brown fox ".repeat(8_000), { literals: ["fox"] });
    expect(times).toMatchObject([{ rule: "quick" }, { rule: "slow" }, { rule: "wide", error: "TOO_MANY_FINDINGS" }]);
    expect(times[0]).not.toHaveProperty("error");
    expect(times[1]!.timeMs).toBeGreaterThan(5 * times[0]!.timeMs);
  });

  test("has no rule that takes a second for 40 KB", () => {
    let state = 1;
    const letter = () => {
      state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
      return state >>> 31 ? "a" : "b";
    };
    const text = Array.from({ length: 40_000 }, letter).join("");
    for (const regex of ["[ab]{0,490}c", ".{0,490}c", "a.{0,490}c", "a.{490}c"]) {
      const company = new Filter({ ruleFile: `version = 1\nrules = [{ id = "a", regex = '${regex}' }]` });
      expect(company.timeRules(text)[0]!.timeMs).toBeLessThan(1_000);
      expect(company.timeRules(text, { timeLimitMs: 1 })[0]!.timeMs).toBeLessThan(1_000);
    }
    const large = errorOf(() => new Filter({ ruleFile: `version = 1\nrules = [{ id = "a", regex = '[ab]{0,9359}c' }]` }));
    expect(large?.code).toBe("RULE_FILE");
  });

  test("is refused when it is not a string", () => {
    for (const ruleFile of [undefined, ["version = 1"]]) {
      expect(() => new Filter({ ruleFile: ruleFile as unknown as string })).toThrow(TypeError);
    }
  });
});

test("keeps the time limit with one rule and with many", () => {
  const letters = "[a-z]{1000}".repeat(10);
  const manyRules = Array.from(
    { length: 800 },
    (_, i) => `[[rules]]\nid = "${i}"\nregex = 'a.{0,480}${i}#'\nkeywords = ["a"]\n`,
  ).join("");
  const nested = (open: string, close: string) => `(?:${open.repeat(50)}a?b?${close.repeat(50)}){1000}[0-9]`;
  const unicode = String.raw`(?:\pL{0,100})+`;
  const filters = [
    new Filter(`[[rules]]\nid = "a"\nregex = '${nested("(", ")")}'`),
    new Filter(`[[rules]]\nid = "a"\nregex = '${nested("(", ")?")}'`),
    new Filter(`[[rules]]\nid = "a"\nregex = '(?s).+'\n[[allowlists]]\nregexes = ['${nested("(", ")")}']`),
    new Filter(`[[rules]]\nid = "a"\nregex = '(?s).+'\n[[rules.allowlists]]\nregexes = ['${nested("(", ")")}']`),
    new Filter(`[[rules]]\nid = "a"\nregex = '${unicode}'`),
    new Filter(`[[rules]]\nid = "a"\nregex = '(?s).+'\n[[allowlists]]\nregexes = ['${unicode}']`),
    new Filter(`[[rules]]\nid = "a"\nregex = '(?s).+'\n[[rules.allowlists]]\nregexes = ['${unicode}']`),
    new Filter({ ruleFile: `version = 1\n${manyRules}` }),
    new Filter(`[[rules]]\nid = "a"\nregex = '${letters}[0-9]'`),
    new Filter(`[[rules]]\nid = "a"\nregex = '${letters}.*[0-9]'`),
    new Filter(`[[rules]]\nid = "a"\nregex = '(?s).+'\n[[allowlists]]\nregexes = ['${letters}[0-9]']`),
    new Filter({ ruleFile: `version = 1\nrules = [{ id = "a", regex = '.{0,490}#' }]` }),
    new Filter({ ruleFile: `version = 1\nrules = [{ id = "a", regex = '(?s)a.{0,480}b.*#' }]` }),
  ];
  let state = 1;
  const letter = () => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state >>> 31 ? "a" : "b";
  };
  const text = Array.from({ length: 1_000_000 }, letter).join("");
  for (const filter of filters) {
    for (const size of [100_000, 1_000_000]) {
      const start = performance.now();
      expect(codeOf(() => filter.find(text.slice(0, size), { timeLimitMs: 100 }))).toBe("TIME_LIMIT");
      expect(performance.now() - start).toBeLessThan(600);
    }
  }
});

test("needs no more memory for many rules that find a long text", () => {
  const rules = Array.from({ length: 8_000 }, (_, i) => `[[rules]]\nid = "${i}"\nregex = '(?s)^.+'\n`).join("");
  for (const filter of [new Filter({ ruleFile: `version = 1\n${rules}` }), new Filter([rules])]) {
    expect(filter.find("ab".repeat(50_000), { timeLimitMs: 60_000 })).toHaveLength(8_000);
    const { wasm } = filter as unknown as { wasm: { memory: WebAssembly.Memory } };
    expect(wasm.memory.buffer.byteLength).toBeLessThan(200 << 20);
  }
}, 60_000);

test("reads many rules with the same keywords in less than 2 seconds", () => {
  const keywords = JSON.stringify([..."abcdefghijklmnopqrst"]);
  const rules = Array.from({ length: 8_000 }, (_, i) => `[[rules]]\nid = "${i}"\nregex = "a"\nkeywords = ${keywords}\n`);
  const start = performance.now();
  new Filter({ ruleFile: `version = 1\n${rules.join("")}` });
  expect(performance.now() - start).toBeLessThan(2_000);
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
