// Lists the findings in a folder like `secret-filter-tools snapshot DIR`, so that
// the output of both can be compared:  bun snapshot.ts DIR
import { readFileSync } from "node:fs";

import { Filter } from "./dist/index.js";

const folder = process.argv[2]!;
const filter = new Filter();
const files = [...new Bun.Glob("**/*").scanSync({ cwd: folder, dot: true })];
const lines = files.flatMap((file) => {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(`${folder}/${file}`));
  const bytes = (units: number) => Buffer.byteLength(text.slice(0, units));
  return filter.find(text, { path: file }).map(({ start, end, rule, class: kind }) =>
    JSON.stringify({ file, start: bytes(start), end: bytes(end), rule, class: kind[0]!.toUpperCase() + kind.slice(1) }),
  );
});
console.log(lines.join("\n"));
