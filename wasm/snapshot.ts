// Lists the findings in a folder like `secret-filter-tools snapshot DIR`, so that
// the output of both can be compared:  bun snapshot.ts DIR [all]
//
// Files that are not UTF-8 are left out.
import { isUtf8 } from "node:buffer";
import { readFileSync } from "node:fs";

import { Filter } from "./dist/index.js";

const folder = process.argv[2]!;
const isAll = process.argv[3] === "all";
const filter = new Filter();
for (const file of new Bun.Glob("**/*").scanSync({ cwd: folder, dot: true })) {
  const content = readFileSync(`${folder}/${file}`);
  if (!isUtf8(content)) continue;
  const text = content.toString();
  const bytes = (units: number) => Buffer.byteLength(text.slice(0, units));
  const options = isAll ? { nearby: true, skipNonSecrets: file, copies: true } : { path: file };
  for (const { start, end, rule, class: name } of filter.find(text, options)) {
    const place = { file, start: bytes(start), end: bytes(end), rule, class: name[0]!.toUpperCase() + name.slice(1) };
    console.log(JSON.stringify(place));
  }
}
