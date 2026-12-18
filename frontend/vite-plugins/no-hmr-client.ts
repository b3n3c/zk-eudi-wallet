import type { Plugin } from "vite";

/**
 * Removes Vite's HMR client from the page. Handing a request to a wallet
 * backgrounds the tab, and the client reloads the page on reconnect, losing the
 * pending Digital Credentials response and its decryption key. Set `VITE_HMR=1`
 * to keep hot reload; application code must never use `import.meta.hot`.
 */
export function noHmrClientPlugin(): Plugin {
  const enabled = process.env.VITE_HMR !== "1";

  return {
    name: "zk-eudi-no-hmr-client",
    apply: "serve",

    transformIndexHtml: {
      // After Vite has injected its own tag, so there is something to remove.
      order: "post",
      handler(html) {
        if (!enabled) return html;
        return html.replace(
          /<script[^>]*src="\/@vite\/client"[^>]*><\/script>\s*/g,
          "",
        );
      },
    },
  };
}
