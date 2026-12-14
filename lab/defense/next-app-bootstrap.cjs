// Load the guarded application graph synchronously. Do not leave a global
// TypeScript resolver (or an ESM loader thread) on Next's request path.
// eslint-disable-next-line @typescript-eslint/no-require-imports -- the bootstrap must run as native CommonJS before TS is available.
const { register } = require("tsx/cjs/api");

const original = require.extensions[".ts"];
const unregister = register();
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports -- load synchronously inside the registration lifetime.
  require("./next-app-main.ts");
} finally {
  unregister();
}
// The IPC handshake has not run yet. Fail before serving if the scoped
// registration leaked into the request lifetime, including in a Python slot.
if (require.extensions[".ts"] !== original) {
  throw new Error("Guarded app retained a TypeScript loader");
}
