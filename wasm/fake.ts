/**
 * Makes fake secrets for tests, so that no file has to hold one.
 *
 * ```ts
 * import { fake } from "@94soon/secret-filter/fake";
 *
 * const key = fake("github-pat");
 * expect(filter.find(key.text)).toMatchObject([{ rule: "github-pat", start: key.start }]);
 * ```
 *
 * The same name and seed make the same text in TypeScript, in Rust and in the
 * shell, as long as the version of secret-filter stays the same.
 *
 * This entry has a WebAssembly file of its own. A program that imports only
 * `@94soon/secret-filter` does not load it.
 *
 * @module
 */
import { readFileSync } from "node:fs";

/** A made-up secret and the text it stands in. The secret is ASCII. */
export interface Fake {
  /** The name that {@link fake} got. */
  name: string;
  /** The seed that {@link fake} got. */
  seed: number;
  /** The secret alone, for a test that brings its own text. */
  value: string;
  /** A text in which the rule finds the value. Put it on a line of its own. */
  text: string;
  /** The range of the value in `text`, as {@link String.slice} takes it. */
  start: number;
  end: number;
  /** The path that the text needs, for a rule that searches certain files only. */
  path?: string;
}

interface Wasm {
  memory: WebAssembly.Memory;
  result_at(): number;
  result_len(): number;
  names(): void;
  fake(index: number, seed: number): void;
}

const module = new WebAssembly.Module(readFileSync(new URL("./fake.wasm", import.meta.url)));
const wasm = new WebAssembly.Instance(module).exports as unknown as Wasm;

function result() {
  const bytes = new Uint8Array(wasm.memory.buffer, wasm.result_at(), wasm.result_len());
  return JSON.parse(new TextDecoder().decode(bytes));
}

wasm.names();
/**
 * The names of all rules that secret-filter searches with, and those of values
 * that have no rule of their own, such as `password`. The text of the latter is
 * the value alone. A test puts it behind a name such as `DB_PASSWORD=`.
 */
export const [rules, shapes]: readonly [readonly string[], readonly string[]] = result();
const names = [...rules, ...shapes];

let newSeed: number | undefined;

/**
 * The seed of this run: the one in the environment variable `FAKE_SEED`, or a
 * new one, which is then printed to standard error once.
 *
 * @throws {RangeError} when `FAKE_SEED` is not a number from 0 to 4294967295
 */
export function seed(): number {
  const given = process.env.FAKE_SEED;
  if (given !== undefined) return checked(/^\d+$/.test(given) ? Number(given) : NaN);
  if (newSeed === undefined) {
    // Half of the range, so that a test can add to it.
    newSeed = crypto.getRandomValues(new Uint32Array(1))[0]! >>> 1;
    console.error(`Set FAKE_SEED=${newSeed} to get the same fake secrets again.`);
  }
  return newSeed;
}

function checked(seed: number): number {
  if (seed !== seed >>> 0) throw new RangeError("the seed has to be a number from 0 to 4294967295");
  return seed;
}

/**
 * Makes the fake for the name of a rule or a shape. See {@link rules} and
 * {@link shapes}.
 *
 * For a second value of the same rule, take another seed, such as `seed() + 1`.
 *
 * @param chosenSeed the {@link seed} of this run, unless you pass another
 * @throws {RangeError} when no rule and no shape has this name, or the seed is
 *   not a number from 0 to 4294967295
 */
export function fake(name: string, chosenSeed: number = seed()): Fake {
  const index = names.indexOf(name);
  if (index < 0) throw new RangeError(`no rule or shape has the name ${JSON.stringify(name)}`);
  wasm.fake(index, checked(chosenSeed));
  const { path, ...made } = result();
  return { ...made, value: made.text.slice(made.start, made.end), ...(path === null ? {} : { path }) };
}
