import { spawn } from "node:child_process";
import type { IncomingMessage, ServerResponse } from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, URL } from "node:url";
import type { Plugin } from "vite";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CAPTURES = path.join(ROOT, "docs", "real-pid", "captures");

/**
 * Dev-only endpoints that run blockchain scripts on the page's behalf. The
 * certificate a credential carries only exists inside the browser, which may
 * be an emulator with no reachable devtools, so the page posts it here.
 * `apply: "serve"` keeps all of it out of any build.
 */
export function registerIssuerPlugin(): Plugin {
  return {
    name: "zk-eudi-register-issuer",
    apply: "serve",

    configureServer(server) {
      // Writes the raw presentation (or circuit inputs) to disk so a failing credential
      // can be replayed in Node. `/bundle/<run>/<file>` writes one capture file
      // (src/capture.ts) to docs/real-pid/captures/<run>/; both names are single path
      // segments not starting with a dot, so nothing lands outside that folder.
      server.middlewares.use("/__dev/capture", (request, response) => {
        if (request.method !== "POST") {
          response.statusCode = 405;
          response.end("POST only");
          return;
        }

        const chunks: Buffer[] = [];
        request.on("data", (chunk: Buffer) => chunks.push(chunk));
        request.on("end", () => {
          const body = Buffer.concat(chunks);
          const url = request.url ?? "";
          const bundle = /^\/bundle\/([\w-]+)\/([\w-][\w.-]*)$/.exec(url);

          if (bundle) {
            const folder = path.join(CAPTURES, bundle[1]!);
            fs.mkdirSync(folder, { recursive: true });
            fs.writeFileSync(path.join(folder, bundle[2]!), body);
          } else if (url.startsWith("/bundle/")) {
            response.statusCode = 400;
            response.end("bad capture file name");
            return;
          } else {
            const name = url.includes("inputs")
              ? "circuit-inputs.json"
              : "presentation.txt";
            fs.writeFileSync(path.join(ROOT, "blockchain", name), body);
          }
          response.statusCode = 204;
          response.end();
        });
      });

      // Presents an issuer certificate to the registry. The script has no
      // special authority; the contract does the verifying.
      server.middlewares.use("/__dev/register-issuer", (request, response) =>
        withJsonBody(request, response, async (body) => {
          const certificate = body.certificate;
          if (typeof certificate !== "string" || certificate.length < 100) {
            throw new Error("no certificate in the request");
          }
          return runScript("register-issuer", { X5C: certificate });
        }),
      );

      // Reads a credential's Token Status List on the page's behalf: the
      // issuer sends no CORS headers, so a browser cannot. Narrow on purpose:
      // https only, GET only, and a cap on what it will read back.
      server.middlewares.use("/__dev/status-list", async (request, response) => {
        const target = new URL(
          request.url ?? "",
          "http://localhost",
        ).searchParams.get("uri");

        const reply = (status: number, body: string, type = "text/plain") => {
          response.statusCode = status;
          response.setHeader("Content-Type", type);
          response.end(body);
        };

        if (!target || !target.startsWith("https://")) {
          reply(400, "uri must be an https URL");
          return;
        }

        try {
          const upstream = await fetch(target, {
            headers: { Accept: "application/statuslist+jwt" },
          });
          const body = await upstream.text();
          if (body.length > 2_000_000) {
            reply(502, "status list is implausibly large");
            return;
          }
          reply(upstream.status, body, "application/statuslist+jwt");
        } catch (error) {
          reply(
            502,
            error instanceof Error ? error.message : String(error),
          );
        }
      });

      // Deploys an account that would otherwise wait for its first transfer.
      // Somebody has to pay for it, which is why it is the dev server here.
      server.middlewares.use("/__dev/deploy-account", (request, response) =>
        withJsonBody(request, response, async (body) =>
          runScript("create-account", {
            COMMITMENT: bytes32(body, "commitment"),
            ISSUER_QX: bytes32(body, "issuerQx"),
            ISSUER_QY: bytes32(body, "issuerQy"),
          }),
        ),
      );
    },
  };
}

function runScript(
  script: string,
  env: Record<string, string>,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.platform === "win32" ? "npx.cmd" : "npx",
      ["hardhat", "run", "--network", "localhost", `scripts/${script}.ts`],
      {
        cwd: path.join(ROOT, "blockchain"),
        shell: process.platform === "win32",
        env: { ...process.env, ...env },
      },
    );

    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.on("error", reject);
    child.on("exit", (code) =>
      code === 0
        ? resolve(output.trim())
        : reject(new Error(output.trim() || `${script} exited ${code}`)),
    );
  });
}

/** Reads a JSON body, or answers with what was wrong. */
function withJsonBody(
  request: IncomingMessage,
  response: ServerResponse,
  handle: (body: Record<string, unknown>) => Promise<unknown>,
) {
  if (request.method !== "POST") {
    response.statusCode = 405;
    response.end("POST only");
    return;
  }

  let raw = "";
  request.on("data", (chunk) => (raw += chunk));
  request.on("end", async () => {
    const reply = (status: number, payload: unknown) => {
      response.statusCode = status;
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify(payload));
    };

    try {
      reply(200, { output: await handle(JSON.parse(raw)) });
    } catch (error) {
      reply(error instanceof SyntaxError ? 400 : 500, {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });
}

/** Throws unless the value is 32 bytes of hex. */
function bytes32(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error(`${key} must be 0x followed by 64 hex digits`);
  }
  return value;
}
