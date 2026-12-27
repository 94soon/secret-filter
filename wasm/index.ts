import { readFileSync } from "node:fs";

/**
 * How sure a rule is.
 *
 * - `key`: the shape alone says that it is a secret, such as a token with the
 *   prefix of a vendor.
 * - `assigned`: the value right behind the name of a secret, as in a
 *   configuration.
 * - `guess`: a name nearby or the randomness of the value suggests it.
 */
export type Class = "key" | "assigned" | "guess";

/**
 * Where the rule behind a finding comes from.
 *
 * - `gitleaks`: a default rule of gitleaks. This package adds some exceptions and
 *   patterns to `generic-api-key`, which still counts as a rule of gitleaks.
 * - `secret-filter`: a rule of this package that gitleaks does not have.
 * - `config`: a rule of the caller's configuration. This includes a built-in rule
 *   that the configuration changes with a `[[rules]]` entry of the same id,
 *   whatever the entry sets. An allowlist with `targetRules` is no such entry.
 * - `literal`: no rule, but one of {@link FindOptions.literals}.
 */
export type Origin = "gitleaks" | "secret-filter" | "config" | "literal";

/** One secret, described by its place. It never contains the value. */
export interface Found {
  /** The id of the rule, or `literal` for one of {@link FindOptions.literals}. */
  rule: string;
  /** What the rule looks for, in words. */
  name: string;
  class: Class;
  /**
   * Where the rule comes from. Rules of several origins can find one value, so
   * look at all results of {@link Filter.find} to decide by origin.
   * {@link Filter.mask} hands over only the most certain of those that overlap.
   */
  origin: Origin;
  /** The range in the string, as {@link String.slice} takes it. */
  start: number;
  end: number;
  /** The line of `start`, counted from 1. */
  line: number;
}

export interface FindOptions {
  /**
   * Where the text comes from. Some rules apply to certain files only.
   *
   * As in gitleaks, an allowlist can exclude a path as a whole. No rule searches
   * the text then, only `literals` are found. Leave the path out when its author
   * is not trusted.
   */
  path?: string;
  /**
   * Values that are known to be secret. Every place where the text holds one of
   * them exactly as given is found. The decoded forms of the text are searched
   * too. No path, allowlist or comment hides a literal.
   */
  literals?: string[];
  /** Whether a `gitleaks:allow` comment hides what rules find on its line. */
  honorAllowComments?: boolean;
  /** How long the search may take, in milliseconds. The default is 10,000. */
  timeLimitMs?: number;
}

export type ErrorCode =
  | "CONFIG"
  | "INPUT_TOO_LARGE"
  | "TIME_LIMIT"
  | "TOO_MANY_FINDINGS"
  | "EMPTY_LITERAL"
  | "RULE_TOO_LARGE"
  | "RANGE"
  | "CRASH";

/**
 * The text could not be checked, or not be masked. It may hold secrets: do not
 * treat this like an empty result.
 */
export class SecretFilterError extends Error {
  override name = "SecretFilterError";
  constructor(
    readonly code: ErrorCode,
    message: string,
  ) {
    super(message);
  }
}

interface Wasm {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  result_at(): number;
  result_len(): number;
  filter_new(at: number, len: number): number;
  excludes_path(filter: number, at: number, len: number): number;
  find(filter: number, textAt: number, textLen: number, optionsAt: number, optionsLen: number): number;
  mask(filter: number, textAt: number, textLen: number, foundAt: number, foundLen: number): number;
  set_replacement(at: number, len: number): void;
}

const encoder = new TextEncoder();
// A byte order mark is part of the text, so it has to stay.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
let module: WebAssembly.Module | undefined;

/**
 * A set of rules that finds and masks secrets.
 *
 * Create one and keep it: a rule is prepared when one of its words first occurs
 * in a text, and stays prepared.
 */
export class Filter {
  private wasm?: Wasm;
  private filter = 0;
  private replacement: (item: Found) => string = () => "";
  private readonly config: string;

  /**
   * One configuration in the format of gitleaks is added to the built-in rules.
   *
   * Several, the innermost first, are laid over each other as gitleaks 8.30.1
   * does with up to three files that extend each other by `path`. The built-in
   * rules are then there only if `extend.useDefault` asks for them. The caller
   * reads the files, so `extend.path` itself has no effect. A list of one text
   * follows these rules too, and an empty list means the built-in rules.
   *
   * @throws {SecretFilterError} with the code `CONFIG` when it cannot be read
   * @throws {TypeError} when it is neither a string nor a list of strings
   */
  constructor(config: string | readonly string[] = "") {
    if (![config].flat().every((text) => typeof text === "string")) {
      throw new TypeError("the configuration is not a string");
    }
    this.config = JSON.stringify(config);
    this.instance();
  }

  /**
   * Whether the configuration excludes a file or a folder as a whole. gitleaks
   * asks this while it walks through a folder, and does not go below one that is
   * excluded.
   *
   * Pass the path as the walk names it, with `/` between folders and none at the
   * end. An allowlist with `condition = "AND"` and something else beside the
   * paths excludes no path as a whole. `gitleaks dir` 8.30.1 skips such a path
   * without a look at the condition.
   *
   * @throws {SecretFilterError} with the code `RULE_TOO_LARGE`
   * @throws {TypeError} when `path` is not a string
   */
  excludesPath(path: string): boolean {
    if (typeof path !== "string") throw new TypeError("the path is not a string");
    return this.call((wasm) => {
      const ok = wasm.excludes_path(this.filter, ...this.write(wasm, path));
      return JSON.parse(this.result(wasm, ok));
    });
  }

  /**
   * Finds the secrets in `text`, in the order of their place. Results can
   * overlap.
   *
   * Turn bytes into a string first, and give that same string to {@link mask}.
   *
   * @throws {SecretFilterError} when the text was not fully checked
   * @throws {TypeError} when `text` is not a string
   */
  find(text: string, options: FindOptions = {}): Found[] {
    if (typeof text !== "string") throw new TypeError("the text is not a string");
    const { path, literals, honorAllowComments, timeLimitMs } = options;
    const limit = timeLimitMs === undefined ? undefined : Math.min(Math.max(Math.round(timeLimitMs), 0), 0xffffffff);
    return this.call((wasm) => {
      const given = JSON.stringify({ path, literals, honorAllowComments, timeLimitMs: limit });
      const ok = wasm.find(this.filter, ...this.write(wasm, text), ...this.write(wasm, given));
      return JSON.parse(this.result(wasm, ok));
    });
  }

  /**
   * Replaces every found secret in `text`. Findings that overlap are replaced
   * together: `replacement` gets the most certain of them, with the whole range.
   *
   * `text` has to be the same string that {@link find} got. Not every other
   * string leads to an error.
   *
   * A surrogate without its partner becomes U+FFFD in the result.
   *
   * @throws {SecretFilterError} with the code `RANGE` when a range in `found`
   *   does not fit `text`
   * @throws {TypeError} when `text` is not a string
   */
  mask(text: string, found: Found[], replacement: (item: Found) => string): string {
    if (typeof text !== "string") throw new TypeError("the text is not a string");
    return this.call((wasm) => {
      this.replacement = replacement;
      const ok = wasm.mask(this.filter, ...this.write(wasm, text), ...this.write(wasm, JSON.stringify(found)));
      return this.result(wasm, ok);
    });
  }

  private instance(): Wasm {
    if (this.wasm) return this.wasm;
    module ??= new WebAssembly.Module(readFileSync(new URL("./secret_filter.wasm", import.meta.url)));
    const { exports } = new WebAssembly.Instance(module, {
      secret_filter: { now: () => performance.now(), replace: () => this.replace() },
    });
    const wasm = exports as unknown as Wasm;
    this.filter = wasm.filter_new(...this.write(wasm, this.config));
    this.result(wasm, this.filter);
    this.wasm = wasm;
    return wasm;
  }

  private call<T>(run: (wasm: Wasm) => T): T {
    const wasm = this.instance();
    try {
      return run(wasm);
    } catch (error) {
      if (error instanceof SecretFilterError) throw error;
      // The state of the instance is unknown. The next call gets a new one.
      this.wasm = undefined;
      if (error instanceof WebAssembly.RuntimeError) {
        throw new SecretFilterError("CRASH", "the filter stopped unexpectedly");
      }
      throw error;
    }
  }

  /** Copies a text into the memory of the instance, which then owns the copy. */
  private write(wasm: Wasm, text: string): [at: number, len: number] {
    const bytes = encoder.encode(text);
    const at = wasm.alloc(bytes.length);
    new Uint8Array(wasm.memory.buffer).set(bytes, at);
    return [at, bytes.length];
  }

  private result(wasm: Wasm, ok: number): string {
    const text = decoder.decode(new Uint8Array(wasm.memory.buffer, wasm.result_at(), wasm.result_len()));
    if (ok) return text;
    const { code, message } = JSON.parse(text);
    throw new SecretFilterError(code, message);
  }

  private replace(): void {
    const wasm = this.wasm as Wasm;
    const item: Found = JSON.parse(this.result(wasm, 1));
    wasm.set_replacement(...this.write(wasm, this.replacement(item)));
  }
}
