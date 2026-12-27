// Prints the fakes like `secret-filter-tools fakes`, so that the output of both
// can be compared:  FAKE_SEED=1 bun fakes.ts
import { fake, rules, shapes } from "./dist/fake.js";

for (const rule of [...rules, ...shapes]) {
  const { name, seed, text, start, end, path = null } = fake(rule);
  console.log(JSON.stringify({ name, seed, text, start, end, path }));
}
