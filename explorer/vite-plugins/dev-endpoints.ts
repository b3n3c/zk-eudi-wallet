import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, URL } from "node:url";
import type { Plugin } from "vite";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const BLOCKCHAIN = path.join(ROOT, "..", "blockchain");

/** Whether a JSON-RPC node is actually listening at `url`, without throwing. */
async function answers(url: string): Promise<boolean> {
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      signal: AbortSignal.timeout(1500),
    });
    if (!response.ok) return false;
    const body = (await response.json()) as { result?: unknown };
    return typeof body.result === "string";
  } catch {
    return false;
  }
}

/** `wsl.exe hostname -I`, split into individual addresses. Empty on any failure. */
function wslAddresses(): Promise<string[]> {
  return new Promise((resolve) => {
    const child = spawn("wsl.exe", ["--", "hostname", "-I"]);
    let output = "";
    child.stdout?.on("data", (chunk) => (output += chunk));
    child.on("error", () => resolve([]));
    child.on("exit", (code) => {
      resolve(code === 0 ? output.trim().split(/\s+/).filter(Boolean) : []);
    });
  });
}

/**
 * Finds an RPC URL this dev server can reach, asking WSL for its address when
 * WSL2's localhost forwarding breaks. Mirrors `scripts/dev-stack.mjs`.
 */
async function discoverRpcUrl(candidate: string): Promise<string> {
  if (await answers(candidate)) return candidate;
  if (process.platform !== "win32") return candidate;

  const port = new URL(candidate).port || "8545";
  for (const ip of await wslAddresses()) {
    const discovered = `http://${ip}:${port}`;
    if (await answers(discovered)) return discovered;
  }
  return candidate;
}

/** Dev-only conveniences; `apply: "serve"` keeps them out of any build. */
export function devEndpointsPlugin(): Plugin {
  return {
    name: "zk-eudi-explorer-dev-endpoints",
    apply: "serve",

    configureServer(server) {
      // Re-resolved on every request: WSL can drop and reassign its address mid-session.
      server.middlewares.use("/__dev/rpc-url", (request, response) => {
        const candidate =
          new URL(request.url ?? "", "http://localhost").searchParams.get("candidate") ??
          "http://127.0.0.1:8545";

        discoverRpcUrl(candidate)
          .then((url) => {
            response.setHeader("Content-Type", "application/json");
            response.end(JSON.stringify({ url }));
          })
          .catch((error) => {
            response.statusCode = 500;
            response.end(error instanceof Error ? error.message : String(error));
          });
      });

      // Read fresh on every request, so a redeploy during the demo shows up
      // the next time the page asks.
      server.middlewares.use("/__dev/deployment", (request, response) => {
        const chainId = new URL(
          request.url ?? "",
          "http://localhost",
        ).searchParams.get("chainId");

        if (!chainId || !/^\d+$/.test(chainId)) {
          response.statusCode = 400;
          response.end("?chainId=<number> required");
          return;
        }

        const recordPath = path.join(
          BLOCKCHAIN,
          "deployments",
          `${chainId}.json`,
        );
        if (!fs.existsSync(recordPath)) {
          response.statusCode = 404;
          response.setHeader("Content-Type", "text/plain");
          response.end(
            `no deployment record at blockchain/deployments/${chainId}.json — ` +
              `run \`npm run deploy:local\` or \`npm run dev:stack\` first`,
          );
          return;
        }

        response.setHeader("Content-Type", "application/json");
        response.end(fs.readFileSync(recordPath, "utf8"));
      });
    },
  };
}
