// Lists the findings in a folder like `secret-filter-tools snapshot DIR`, or the hash of
// each masked text like `python/tests/snapshot.py`, so that the output can be compared:
//
//   bun snapshot.ts DIR [all | masked]
//
// Files that are not UTF-8 are left out.
import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { Filter } from "./dist/index.js";

const folder = process.argv[2]!;
const mode = process.argv[3];
const filter = new Filter();
for (const file of new Bun.Glob("**/*").scanSync({ cwd: folder, dot: true })) {
  const content = readFileSync(`${folder}/${file}`);
  if (!isUtf8(content)) continue;
  const text = content.toString();
  const bytes = (units: number) => Buffer.byteLength(text.slice(0, units));
  const options = mode ? { nearby: true, skipNonSecrets: file, copies: true } : { path: file };
  const found = filter.find(text, options);
  if (mode === "masked") {
    const masked = filter.mask(text, found, (item) => `[${item.rule} 비밀 😀 ${item.line}]`);
    console.log(JSON.stringify({ file, sha256: createHash("sha256").update(masked).digest("hex") }));
    continue;
  }
  for (const { start, end, rule, class: name } of found) {
    const place = { file, start: bytes(start), end: bytes(end), rule, class: name[0]!.toUpperCase() + name.slice(1) };
    console.log(JSON.stringify(place));
  }
}
