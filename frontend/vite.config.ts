import { createLogger, defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import wasm from "vite-plugin-wasm";
import { registerIssuerPlugin } from "./vite-plugins/register-issuer.js";
import { signRequestPlugin } from "./vite-plugins/sign-request.js";
import { benchPlugin } from "./vite-plugins/bench.js";
import { noHmrClientPlugin } from "./vite-plugins/no-hmr-client.js";
import { fileURLToPath, URL } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));

// Off by default; see vite-plugins/no-hmr-client.ts for why.
const hmr = process.env.VITE_HMR === "1";

// bb.js ships sourcemaps that reference TypeScript sources it does not
// publish, and Vite warns once per file on every start. Drop just that message.
const logger = createLogger();
const defaultWarn = logger.warn;
logger.warn = (message, options) => {
  if (message.includes("points to missing source files")) return;
  defaultWarn(message, options);
};

export default defineConfig({
  customLogger: logger,
  plugins: [
    react(),
    wasm(),
    registerIssuerPlugin(),
    signRequestPlugin(),
    // bench.html's job broker; see blockchain/scripts/lib/executors.ts.
    benchPlugin(),
    // Must come last: it strips the client tag Vite injects.
    noHmrClientPlugin(),
  ],

  // bb.js and the Noir wasm glue both use top-level await.
  build: { target: "esnext" },
  esbuild: { target: "esnext" },

  resolve: {
    alias: {
      "@circuit": fileURLToPath(
        new URL("../eudi_zkp/target/eudi_zkp.json", import.meta.url),
      ),
    },
  },

  server: {
    // Keeps 4337 free for the bundler.
    port: 3000,
    strictPort: true,

    // Does not stop the reload on its own (noHmrClientPlugin does that), but
    // it is the switch @vitejs/plugin-react reads to skip Fast Refresh, which
    // would otherwise re-import the client through `import.meta.hot`.
    hmr,

    // The dev-only endpoints write these while a run is in progress; Vite's
    // watcher would otherwise reload the page mid-flow.
    watch: {
      ignored: [
        "**/.dev-rp-key.json",
        "**/.dev-rp-ca.pem",
        "**/presentation.txt",
        "**/circuit-inputs.json",
        "**/docs/real-pid/captures/**",
        "**/e2e.csv",
      ],
    },

    // Bind every interface: the Android emulator's 10.0.2.2 alias points at
    // the host's IPv4 loopback, which the default ::1 bind is invisible to.
    host: true,

    // The emulator sends "10.0.2.2:3000" as its Host header. Note that origin
    // is not a secure context; use `adb reverse tcp:3000 tcp:3000` for proving.
    allowedHosts: ["localhost", "127.0.0.1", "10.0.2.2"],

    fs: { allow: [repoRoot] },

    // barretenberg.wasm runs multi-threaded via SharedArrayBuffer, which needs
    // a cross-origin-isolated page. Without these it silently falls back to
    // the single-threaded build.
    headers: {
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
    },
  },

  // bb.js and the Noir wasm packages must not be pre-bundled by esbuild.
  optimizeDeps: {
    exclude: [
      "@aztec/bb.js",
      "@noir-lang/noir_js",
      "@noir-lang/acvm_js",
      "@noir-lang/noirc_abi",
    ],
  },

  worker: { format: "es" },
});
