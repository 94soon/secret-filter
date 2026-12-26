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

/** One secret, described by its place. It never contains the value. */
export interface Found {
  /** The id of the rule, or `literal` for one of {@link FindOptions.literals}. */
  rule: string;
  /** What the rule looks for, in words. */
  name: string;
  class: Class;
  /** The range in the string, as {@link String.slice} takes it. */
  start: number;
  end: number;
  /** The line of `start`, counted from 1. */
  line: number;
}

export interface FindOptions {
  /** Where the text comes from. Some rules apply to certain files only. */
  path?: string;
  /** Values that are known to be secret. They are found wherever they occur. */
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
   * @param config rules in the format of gitleaks, added to the built-in ones
   * @throws {SecretFilterError} with the code `CONFIG` when it cannot be read
   */
  constructor(config = "") {
    this.config = config;
    this.instance();
  }

  /**
   * Finds the secrets in `text`, in the order of their place. Results can
   * overlap.
   *
   * @throws {SecretFilterError} when the text was not fully checked
   */
  find(text: string, options: FindOptions = {}): Found[] {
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
   * A surrogate without its partner becomes U+FFFD in the result.
   *
   * @throws {SecretFilterError} with the code `RANGE` when a range in `found`
   *   does not fit `text`
   */
  mask(text: string, found: Found[], replacement: (item: Found) => string): string {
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
