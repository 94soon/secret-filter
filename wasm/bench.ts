// Times calls with a text, conversion of the strings included, and prints the
// largest memory of the WebAssembly instance:  bun bench.ts RUNS FILE...
import { readFileSync } from "node:fs";

import { Filter } from "./dist/index.js";

const [runs, ...files] = process.argv.slice(2);
const time = (run: () => unknown) => {
  const start = performance.now();
  run();
  return performance.now() - start;
};

console.log("| text | first call | median | p95 | memory |\n|---|---|---|---|---|");
const all = { nearby: true, skipNonSecrets: "", copies: true };
const runsOf = files.flatMap((file) => [
  { file, name: file, options: {} },
  { file, name: `${file}, all options`, options: all },
]);
for (const { file, name, options } of runsOf) {
  const text = readFileSync(file, "utf8");
  let filter!: Filter;
  const call = () => filter.mask(text, filter.find(text, options), () => "[hidden]");
  const first = time(() => {
    filter = new Filter();
    call();
  });
  const times = Array.from({ length: Number(runs) }, () => time(call)).sort((a, b) => a - b);
  const at = (share: number) => times[Math.ceil(times.length * share) - 1]!.toFixed(2);
  const { memory } = (filter as unknown as { wasm: { memory: WebAssembly.Memory } }).wasm;
  const mib = (memory.buffer.byteLength / 2 ** 20).toFixed(1);
  console.log(`| ${name} | ${first.toFixed(2)} ms | ${at(0.5)} ms | ${at(0.95)} ms | ${mib} MiB |`);
}
