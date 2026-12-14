// Load the guarded application graph synchronously. Do not leave a global
// TypeScript resolver (or an ESM loader thread) on Next's request path.
const { register } = require("tsx/cjs/api");

const unregister = register();
try {
  require("./next-app-main.ts");
} finally {
  unregister();
}
