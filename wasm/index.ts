import { readFileSync } from "node:fs";

/**
 * What a rule finds: a secret, with how sure the rule is, or personal data.
 *
 * - `key`: the shape alone says that it is a secret, such as a token with the
 *   prefix of a vendor.
 * - `assigned`: the value right behind the name of a secret, as in a
 *   configuration.
 * - `guess`: a name nearby or the randomness of the value suggests it.
 * - `personal`: no secret, but personal data such as a customer number. Only a
 *   rule file can have rules of this class.
 */
export type Class = "key" | "assigned" | "guess" | "personal";

/**
 * Where the rule behind a finding comes from.
 *
 * - `gitleaks`: a default rule of gitleaks. This package adds some exceptions and
 *   patterns to `generic-api-key`, which still counts as a rule of gitleaks.
 * - `secret-filter`: a rule of this package that gitleaks does not have.
 * - `config`: a rule of the caller's configuration. This includes a built-in rule
 *   that the configuration changes with a `[[rules]]` entry of the same id,
 *   whatever the entry sets. An allowlist with `targetRules` is no such entry.
 * - `rule-file`: a rule of a {@link RuleFile}.
 * - `literal`: no rule, but one of {@link FindOptions.literals}.
 */
export type Origin = "gitleaks" | "secret-filter" | "config" | "rule-file" | "literal";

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
  /**
   * Whose key it is, such as `GitHub`: the vendor of the rule, or the one whose
   * prefix the value has when its class is `key`. Missing when nothing says it, as
   * for a private key or a password.
   */
  vendor?: string;
  /** The range in the string, as {@link String.slice} takes it. */
  start: number;
  end: number;
  /** The line of `start`, counted from 1. */
  line: number;
  /**
   * Which of {@link FindOptions.literals} were found here, as indices into that
   * list. Missing for the finding of a rule.
   *
   * There are several when the list has a value twice, or when one encoded text
   * holds more than one of them.
   */
  literals?: number[];
}

/**
 * The value of a secret variable. See {@link Filter.secretValues}.
 *
 * It holds the secret itself. Do not log it.
 */
export interface SecretValue {
  /** The name of the variable. */
  name: string;
  /** The value, without the white space around it. */
  value: string;
}

/** The name of a secret file. See {@link Filter.judgeFileName}. */
export interface FileNameMatch {
  /**
   * The id of the entry that fits the path, such as `dotenv`, to decide by. It never
   * changes, and a new entry gets a new id. A program that treats some entries differently
   * can thus tell when an answer has an id that it does not know yet.
   */
  id: string;
  /** The pattern of that entry, such as `.env*`, to show to a person. */
  pattern: string;
  /**
   * Whether this is only the name of a sample or of a source module, such as
   * `.env.example` or `env.d.ts`, so that the file should hold no secret.
   */
  isSample: boolean;
  /**
   * Whether the file counts as secret even when it is committed to a repository.
   *
   * A committed `tests/server.pem` is often a file for tests, and a program may decide to
   * let it pass. A committed `.aws/credentials` is a mistake.
   */
  evenCommitted: boolean;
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
  /**
   * Whether to look further around the name of a secret: in the lines below it, behind
   * other words, in brackets and in the headers of a request.
   *
   * This finds more secrets, and more values that are none. It suits text that is
   * masked. Leave it off where a finding stops somebody's work.
   */
  nearby?: boolean;
  /**
   * Leaves out what a person sees to be no secret: a sentence behind the name of one,
   * the path of a file, the id of a commit, and the checksums in a lock file.
   *
   * The value is the path of the text. For a text without one, `""` turns this on. The path
   * only tells whether the text is a lock file, such as `Cargo.lock`. Unlike with `path`, no
   * allowlist can exclude the whole text by it.
   *
   * Sentences, paths and commit ids are left out only where no other word near them
   * looks like a value, and never when the class of the finding is `key`. What `nearby`
   * adds and the `literals` always stay.
   */
  skipNonSecrets?: string;
  /**
   * Whether to find each other place of a found value too, such as the one in the next
   * line of a log that has no name before it.
   *
   * The finding there has the rule, the class and the origin of the most certain one of
   * the value. A short or ordinary word is not looked for, unless the words behind it are
   * the same too, and one that is only a part of a longer name does not count.
   *
   * Only the text of the same call is searched. When you search a long text in parts, pass
   * the values found in one part as `literals` with the others.
   *
   * A place that a rule of `nearby` has found already gets no second finding, so the copy
   * of a value of the class `key` can have a less certain class there.
   */
  copies?: boolean;
  /**
   * How long the search may take, in milliseconds. The default is 10,000. A call
   * ends within about 0.4 seconds after this limit. Rules that need much of it show
   * in {@link Filter.timeRules}.
   */
  timeLimitMs?: number;
  /**
   * The clock for `timeLimitMs`, in milliseconds from any moment on. It must not go
   * back. The default is `performance.now`, which also counts the time in which the
   * process or the machine stands still. Pass a clock without that time when a search
   * must not fail for it.
   */
  now?: () => number;
}

/**
 * The rules of an organization, such as the shape of its own keys and customer
 * numbers. The README explains the format.
 */
export interface RuleFile {
  /** The content of the file, in TOML. */
  ruleFile: string;
}

/** One thing that is wrong with a {@link RuleFile}. */
export interface RuleFileIssue {
  /** The line in the file, counted from 1. */
  line: number;
  /**
   * What is wrong there. The message quotes the names of fields and rules, but no
   * other value of the file.
   */
  message: string;
}

/** How long a text took with one rule. See {@link Filter.timeRules}. */
export interface RuleTime {
  /** The id of the rule. */
  rule: string;
  /** The time of the search in milliseconds, also when it failed. */
  timeMs: number;
  /** Why the search did not finish. Missing when it did. */
  error?: ErrorCode;
}

export type ErrorCode =
  | "CONFIG"
  | "RULE_FILE"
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
    /**
     * Everything that is wrong with the rule file, up to 100 issues in the order
     * of the lines. Empty unless the code is `RULE_FILE`.
     */
    readonly issues: readonly RuleFileIssue[] = [],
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
  secret_values(at: number, len: number): void;
  judge_file_name(at: number, len: number): void;
  excludes_path(filter: number, at: number, len: number): number;
  find(filter: number, textAt: number, textLen: number, optionsAt: number, optionsLen: number): number;
  time_rules(filter: number, textAt: number, textLen: number, optionsAt: number, optionsLen: number): void;
  mask(filter: number, textAt: number, textLen: number, foundAt: number, foundLen: number): number;
  set_replacement(at: number, len: number): void;
}

const encoder = new TextEncoder();
// A byte order mark is part of the text, so it has to stay.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
let module: WebAssembly.Module | undefined;
const systemNow = () => performance.now();

/**
 * Writes JSON with U+FFFD for a surrogate without its partner, as
 * {@link TextEncoder} does with a text. `JSON.stringify` writes an escape that the
 * other side cannot read.
 */
function toJson(value: unknown): string {
  return JSON.stringify(value).replace(/\\\\|\\ud[89a-f]../g, (escape) => (escape === "\\\\" ? escape : "\uFFFD"));
}

function checkLiterals({ literals = [] }: FindOptions): void {
  // Unlike `every`, `findIndex` sees the holes of a list too.
  if (!Array.isArray(literals) || literals.findIndex((value) => typeof value !== "string") !== -1) {
    throw new TypeError("the literals are not a list of strings");
  }
}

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
  /** The clock of the call that runs. */
  private now = systemNow;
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
   * When a value that `nearby` finds behind a name has more than 200 characters and
   * another finding inside, an allowlist is compared with its first 200 characters only.
   *
   * A {@link RuleFile} makes a filter with the rules of that file, and no others.
   * Use it next to a filter with the built-in rules: search with both and join the
   * findings. The rule file can only add findings then.
   *
   * ```ts
   * const builtin = new Filter();
   * const company = new Filter({ ruleFile });
   * const found = [...builtin.find(text), ...company.find(text)];
   * const masked = builtin.mask(text, found, (item) => `[${item.name}]`);
   * ```
   *
   * @throws {SecretFilterError} with the code `CONFIG` when a configuration cannot
   *   be read, or with the code `RULE_FILE` and the
   *   {@link SecretFilterError.issues} of a rule file
   * @throws {TypeError} when it is neither a string, a list of strings nor a rule
   *   file
   */
  constructor(config: string | readonly string[] | RuleFile = "") {
    const texts = typeof config === "object" && "ruleFile" in config ? [config.ruleFile] : [config].flat();
    if (!texts.every((text) => typeof text === "string")) {
      throw new TypeError("the configuration is not a string");
    }
    this.config = toJson(config);
    this.instance();
  }

  /**
   * Picks the variables whose exact values are worth a search.
   *
   * The result has each variable whose name says that it is a secret and whose
   * value is too rare to stand in a text by accident. A variable that is `undefined`
   * is ignored.
   *
   * A number, the `s` of a plural and endings such as `_OLD` or `_PROD` can follow the
   * word for a secret in the name. A name with `-`, `.` or `/` does not count. The
   * address of a webhook without a login is left out, although it may be a secret. The
   * README lists all endings and all values that are left out.
   *
   * Pass the values to {@link FindOptions.literals} to find them wherever they
   * stand, also without their name. {@link Found.literals} then leads from a finding
   * back to the names. A value that the text escapes, as JSON and HTML do, is not
   * found. One in Base64 is found only from 16 characters of the encoded text on,
   * and the `=` at the end do not count.
   *
   * ```ts
   * const secrets = Filter.secretValues(process.env);
   * const found = filter.find(text, { literals: secrets.map((secret) => secret.value) });
   * const names = found.flatMap((item) => item.literals ?? []).map((i) => secrets[i]!.name);
   * ```
   *
   * The result holds the secrets themselves. Do not log it.
   */
  static secretValues(variables: Readonly<Record<string, string | undefined>>): SecretValue[] {
    const given = Object.entries(variables).filter(([, value]) => typeof value === "string");
    // An instance of its own, so that no filter keeps the values in its memory.
    const filter = new Filter();
    return filter.call((wasm) => {
      wasm.secret_values(...filter.write(wasm, toJson(given)));
      return JSON.parse(filter.result(wasm, 1));
    });
  }

  /** The instance behind {@link judgeFileName}, which needs no rules of the caller. */
  private static builtin?: Filter;

  /**
   * Tells whether `path` is the name of a secret file, such as `.env`, `server.pem` or
   * `.aws/credentials`, or lies below a folder with such a name. Returns `null` when it
   * does not.
   *
   * It looks at the path alone. It does not read commands, the disk, git or settings, and
   * it blocks nothing. Which paths to ask about, and what follows from an answer, is up to
   * the caller.
   *
   * The path has `/` between its folders and is taken as it is written: a `~`, a `..` or a
   * link is not resolved. An entry with a folder, such as `.aws/credentials`, fits only when
   * the path has that folder too, so pass the whole path when you know it. The case of ASCII
   * letters does not matter.
   *
   * A sample such as `.env.example` has an answer too. Look at
   * {@link FileNameMatch.isSample} before you treat the file as secret.
   *
   * ```ts
   * const found = Filter.judgeFileName("deploy/.env.production");
   * if (found && !found.isSample) console.log(`a secret file: ${found.pattern}`);
   * ```
   *
   * @throws {TypeError} when `path` is not a string
   */
  static judgeFileName(path: string): FileNameMatch | null {
    if (typeof path !== "string") throw new TypeError("the path is not a string");
    const filter = (Filter.builtin ??= new Filter());
    return filter.call((wasm) => {
      wasm.judge_file_name(...filter.write(wasm, path));
      return JSON.parse(filter.result(wasm, 1));
    });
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
   * @throws {TypeError} when `text` is not a string, or `literals` not a list of
   *   strings
   */
  find(text: string, options: FindOptions = {}): Found[] {
    if (typeof text !== "string") throw new TypeError("the text is not a string");
    checkLiterals(options);
    return this.call((wasm) => {
      const ok = wasm.find(this.filter, ...this.write(wasm, text), ...this.writeOptions(wasm, options));
      return JSON.parse(this.result(wasm, ok));
    });
  }

  /**
   * Measures how long {@link find} takes with each rule alone.
   *
   * Use it to check a rule file before you accept it, and to name the rule that is
   * too slow or finds too much. The result has the order of the file.
   *
   * The time depends on the text. Pass one that is as long as those you will
   * search and has many places where a match could begin, such as many of the
   * letters that the rules look for. {@link find} can take the sum of the times.
   *
   * Each rule searches the text even if none of its keywords occurs there, so that
   * its cost shows. It gets the whole `timeLimitMs` for itself. `literals` are not
   * searched. The search for the keywords is not measured.
   *
   * The first call on a filter includes the time to prepare the rules.
   *
   * ```ts
   * const slow = company.timeRules(sample).filter((item) => item.error || item.timeMs > 50);
   * ```
   *
   * @throws {TypeError} when `text` is not a string, or `literals` not a list of
   *   strings
   */
  timeRules(text: string, options: FindOptions = {}): RuleTime[] {
    if (typeof text !== "string") throw new TypeError("the text is not a string");
    checkLiterals(options);
    return this.call((wasm) => {
      wasm.time_rules(this.filter, ...this.write(wasm, text), ...this.writeOptions(wasm, options));
      return JSON.parse(this.result(wasm, 1));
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
      const ok = wasm.mask(this.filter, ...this.write(wasm, text), ...this.write(wasm, toJson(found)));
      return this.result(wasm, ok);
    });
  }

  private instance(): Wasm {
    if (this.wasm) return this.wasm;
    module ??= new WebAssembly.Module(readFileSync(new URL("./secret_filter.wasm", import.meta.url)));
    const { exports } = new WebAssembly.Instance(module, {
      secret_filter: { now: () => this.now(), replace: () => this.replace() },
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
    } finally {
      this.now = systemNow;
    }
  }

  /** Copies a text into the memory of the instance, which then owns the copy. */
  private write(wasm: Wasm, text: string): [at: number, len: number] {
    const bytes = encoder.encode(text);
    const at = wasm.alloc(bytes.length);
    new Uint8Array(wasm.memory.buffer).set(bytes, at);
    return [at, bytes.length];
  }

  private writeOptions(wasm: Wasm, options: FindOptions): [at: number, len: number] {
    if (options.now) this.now = options.now;
    const { timeLimitMs: limit } = options;
    const timeLimitMs = limit === undefined ? undefined : Math.min(Math.max(Math.round(limit), 0), 0xffffffff);
    return this.write(wasm, toJson({ ...options, timeLimitMs }));
  }

  private result(wasm: Wasm, ok: number): string {
    const text = decoder.decode(new Uint8Array(wasm.memory.buffer, wasm.result_at(), wasm.result_len()));
    if (ok) return text;
    const { code, message, issues } = JSON.parse(text);
    throw new SecretFilterError(code, message, issues);
  }

  private replace(): void {
    const wasm = this.wasm as Wasm;
    const item: Found = JSON.parse(this.result(wasm, 1));
    wasm.set_replacement(...this.write(wasm, this.replacement(item)));
  }
}
