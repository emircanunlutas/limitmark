// Load the guarded application graph synchronously. Do not leave a global
// TypeScript resolver (or an ESM loader thread) on Next's request path.
import { createRequire } from "node:module";
import { register } from "tsx/cjs/api";

const load = createRequire(import.meta.url);
const unregister = register();
try {
  load("./next-app-main.ts");
} finally {
  unregister();
}
