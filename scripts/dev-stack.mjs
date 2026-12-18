#!/usr/bin/env node
/**
 * Brings the local stack up against an already-running Anvil node
 * (`npm run dev:node`): deploys and configures the contracts, writes
 * frontend/.env.local, then starts the Voltaire bundler in Docker (:4337) and
 * the Vite dev server (:3000). Ctrl-C stops the frontend and the container.
 *
 *   node scripts/dev-stack.mjs [options]
 *
 *     --no-bundler            skip Docker entirely
 *     --no-web                skip the Vite dev server
 *     --node-url <url>        default http://127.0.0.1:8545
 *     --bundler-port <n>      default 4337
 *     --docker-network <m>    "host" or "bridge"; default host on Linux/WSL
 *     --public-host <host>    host the browser uses; 10.0.2.2 for an emulator
 *     --logs                  follow the bundler's logs instead of detaching
 *     --no-adb                skip `adb reverse` port forwarding
 */
import { spawn } from "node:child_process";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import {
  IS_WINDOWS,
  adbDevices,
  banner,
  capture,
  forwardLines,
  makeLogger,
  parseArgs,
  resolveDockerCommand,
} from "./lib/cli.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const VOLTAIRE_IMAGE = "ghcr.io/candidelabs/voltaire/voltaire-bundler:latest";
const CONTAINER = "zk-eudi-bundler";

/**
 * Dev-only bundler signer. Published in this repository; the deploy script
 * funds its address on the local chain. It must never hold value elsewhere.
 */
const BUNDLER_SECRET =
  "0x4f3edf983ac636a65a842ce7c78d9aa706d3b113b37e6ac1b9e5b0b1d47d0b41";

const { flag, value } = parseArgs();

const WANT_BUNDLER = !flag("--no-bundler");
const WANT_WEB = !flag("--no-web");
const WANT_ADB = !flag("--no-adb");
const FOLLOW_LOGS = flag("--logs");

/**
 * The node URL as given. `NODE_URL` is how this process reaches the node (maybe
 * through WSL2 discovery); a container inside WSL2's network uses this one.
 */
const REQUESTED_NODE_URL = value("--node-url", "http://127.0.0.1:8545");
let NODE_URL = REQUESTED_NODE_URL;

/** Last reachable node URL; hardhat.config.ts falls back to it for `--network localhost`. */
const NODE_URL_CACHE = path.join(ROOT, "blockchain", ".dev-stack-node-url");
const BUNDLER_PORT = Number(value("--bundler-port", "4337"));
// Voltaire serves JSON-RPC at /rpc, not at the root. Resolved the same way
// NODE_URL is: with --network host inside WSL2 it needs the same fallback.
let BUNDLER_URL = `http://127.0.0.1:${BUNDLER_PORT}/rpc`;

/**
 * Host the browser uses. An emulator's 10.0.2.2 alias is not a secure context,
 * so emulators need `adb reverse` instead.
 */
const PUBLIC_HOST = value("--public-host", "127.0.0.1");
const publicUrl = (url) => url.replace("127.0.0.1", PUBLIC_HOST);
const WEB_PORT = 3000;

/**
 * Network mode for the container, or undefined to work it out from the
 * engine. A Linux engine supports `--network host`; Docker Desktop's VM does
 * not, so there the port is published and the host is host.docker.internal.
 */
const DOCKER_NETWORK_OVERRIDE = value("--docker-network", undefined);

/** Set once adb port forwarding is in place, so shutdown can undo it. */
let adbReverse = null;

/** How to invoke docker. Filled in by resolveDocker(). */
let docker = { command: "docker", prefix: [], via: "direct" };
const dockerArgs = (args) => [...docker.prefix, ...args];

const log = makeLogger({
  deploy: "[35m",
  bundler: "[33m",
  web: "[32m",
  adb: "[36m",
});

function logsCommand() {
  return [docker.command, ...docker.prefix, "logs", "-f", CONTAINER].join(" ");
}

const children = [];
let shuttingDown = false;

function start(service, command, args, options = {}) {
  const child = spawn(command, args, {
    cwd: options.cwd ?? ROOT,
    // npm and npx are .cmd shims on Windows and are not directly executable.
    shell: IS_WINDOWS,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, ...options.env },
  });

  forwardLines(child, (line) => log(service, line));

  child.on("exit", (code, signal) => {
    if (shuttingDown) return;
    log(service, `exited (${signal ?? `code ${code}`})`);
    if (code !== 0) shutdown(1);
  });

  children.push({ service, child });
  return child;
}

function run(service, command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = start(service, command, args, options);
    const index = children.findIndex((entry) => entry.child === child);
    child.removeAllListeners("exit");
    child.on("exit", (code) => {
      if (index >= 0) children.splice(index, 1);
      code === 0
        ? resolve()
        : reject(new Error(`${command} ${args.join(" ")} exited with ${code}`));
    });
    child.on("error", reject);
  });
}

function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  banner("Shutting down…");

  for (const { service, child } of children) {
    log(service, "stopping");
    if (IS_WINDOWS && child.pid) {
      // A shell-spawned child owns a process tree that child.kill() misses.
      spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
      });
    } else {
      child.kill("SIGTERM");
    }
  }

  if (WANT_BUNDLER) {
    log("bundler", `removing container ${CONTAINER}`);
    spawn(docker.command, dockerArgs(["rm", "-f", CONTAINER]), {
      stdio: "ignore",
      shell: IS_WINDOWS,
    });
  }

  if (adbReverse) {
    log("adb", "removing port forwarding");
    for (const port of adbReverse.ports) {
      spawn("adb", ["-s", adbReverse.serial, "reverse", "--remove", `tcp:${port}`], {
        stdio: "ignore",
        shell: IS_WINDOWS,
      });
    }
  }

  process.stdout.write("\nThe node is still running — it was not ours to stop.\n\n");
  setTimeout(() => process.exit(code), 700);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * `timeoutMs` only when asked: address discovery probes several unknown
 * addresses, some on a Docker bridge with nothing listening and no active
 * refusal, where the OS connect timeout is tens of seconds per address.
 */
async function rpc(url, method, params = [], timeoutMs) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined,
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const body = await response.json();
  if (body.error) throw new Error(body.error.message ?? "rpc error");
  return body.result;
}

/**
 * Waits for a TCP port to stop accepting connections. `docker rm -f` returns
 * before the host port is released, and a replacement started immediately
 * dies on bind with "Address in use", off screen because it is detached.
 */
async function waitForPortFree(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const inUse = await new Promise((resolve) => {
      const socket = net.connect({ port, host: "127.0.0.1" });
      socket.setTimeout(700);
      socket.on("connect", () => (socket.destroy(), resolve(true)));
      socket.on("error", () => resolve(false));
      socket.on("timeout", () => (socket.destroy(), resolve(false)));
    });
    if (!inUse) return true;
    await sleep(400);
  }
  return false;
}

/**
 * Waits for an RPC method to answer, retrying every WSL-discovered address on
 * each pass: a fresh `--network host` container needs both address discovery
 * and time to bind. Returns the URL that answered.
 */
async function waitForRpcAnywhere(candidate, method, timeoutMs) {
  const candidates = await candidateUrls(candidate);
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    if (shuttingDown) throw new Error("cancelled");

    // In parallel: unreachable candidates wait out their timeouts instead of failing fast.
    const attempts = await Promise.allSettled(
      candidates.map((url) => rpc(url, method, [], 1500).then(() => url)),
    );
    const succeeded = attempts.find((a) => a.status === "fulfilled");
    if (succeeded) return succeeded.value;
    const failed = attempts.find((a) => a.status === "rejected");
    if (failed) last = failed.reason;

    await sleep(400);
  }
  throw new Error(
    `${candidate} did not answer ${method} within ${timeoutMs / 1000}s` +
      (candidates.length > 1
        ? `, tried ${candidates.length} addresses (${candidates.join(", ")})`
        : "") +
      (last instanceof Error ? ` (last error: ${last.message})` : ""),
  );
}

/** Whether `url` has a JSON-RPC node actually listening, without throwing. */
async function answers(url) {
  return rpc(url, "eth_chainId", [], 1500).then(() => true).catch(() => false);
}

/**
 * `candidate`, then the same URL with its host swapped for every address
 * `wsl.exe hostname -I` reports, port and path preserved.
 */
async function candidateUrls(candidate) {
  if (!IS_WINDOWS) return [candidate];
  const { code, output } = await capture("wsl.exe", ["--", "hostname", "-I"]);
  if (code !== 0) return [candidate];
  const ips = output.trim().split(/\s+/).filter(Boolean);
  return [
    candidate,
    ...ips.map((ip) => {
      const url = new URL(candidate);
      url.hostname = ip;
      return url.toString();
    }),
  ];
}

/**
 * Finds an address this process can reach the node at. 127.0.0.1 works unless
 * WSL2's localhost forwarding breaks; then WSL is asked for its current address.
 */
async function discoverReachableUrl(candidate) {
  if (await answers(candidate)) return candidate;
  if (!IS_WINDOWS) return candidate;

  log("deploy", `${candidate} did not answer -- asking WSL for its own address...`);
  for (const url of (await candidateUrls(candidate)).slice(1)) {
    if (await answers(url)) {
      log(
        "deploy",
        `WSL2 localhost forwarding looks broken; using ${url} instead ` +
          `(from \`wsl.exe hostname -I\`)`,
      );
      return url;
    }
  }
  return candidate;
}

/** Best-effort: a stale or missing cache only ever costs a fallback later. */
function cacheNodeUrl(url) {
  try {
    fs.writeFileSync(NODE_URL_CACHE, url);
  } catch {
    // Not writable. The URL still works this run.
  }
}

async function requireNode() {
  banner("> Checking the node");

  let chainIdHex;
  try {
    NODE_URL = await discoverReachableUrl(NODE_URL);
    chainIdHex = await rpc(NODE_URL, "eth_chainId");
  } catch (error) {
    throw new Error(
      `No JSON-RPC node answering at ${NODE_URL}` +
        (IS_WINDOWS ? " (WSL2's own address didn't answer either)" : "") +
        `.\n\n` +
        `  Start one first, in another terminal:\n` +
        `    npm run dev:node\n\n` +
        `  (which is the same anvil invocation, but resolves Foundry's\n` +
        `  anvil by asking candidates what they are rather than taking\n` +
        `  the first thing on the PATH called that, and says why if\n` +
        `  127.0.0.1 cannot reach the node it just started.)\n\n` +
        `  Or point this script elsewhere with --node-url <url>.\n` +
        `  (${error instanceof Error ? error.message : String(error)})`,
    );
  }

  // Everything downstream reads this same resolved address from here on.
  process.env.LOCAL_RPC_URL = NODE_URL;
  cacheNodeUrl(NODE_URL);

  const chainId = Number(chainIdHex);
  const client = await rpc(NODE_URL, "web3_clientVersion").catch(() => "unknown client");
  log("deploy", `${NODE_URL} · chain id ${chainId} · ${client}`);

  // Installing the EntryPoint at its canonical address needs a cheat method.
  const setCodeArgs = ["0x0000000000000000000000000000000000000001", "0x"];
  const supportsSetCode = await rpc(NODE_URL, "anvil_setCode", setCodeArgs)
    .then(() => true)
    .catch(() =>
      rpc(NODE_URL, "hardhat_setCode", setCodeArgs)
        .then(() => true)
        .catch(() => false),
    );

  if (!supportsSetCode) {
    throw new Error(
      `The node at ${NODE_URL} supports neither anvil_setCode nor hardhat_setCode.\n\n` +
        `  The EntryPoint has to be installed at its canonical address\n` +
        `  (0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108), which needs one of them.\n` +
        `  Use anvil or a Hardhat node for local development.`,
    );
  }

  return chainId;
}

/**
 * Forwards host ports onto an attached Android device so the page is served
 * from localhost, a secure context. The mappings vanish on emulator restart.
 */
async function setupAdbReverse(ports) {
  const devices = await adbDevices();
  if (devices === null) return null;

  if (devices.length === 0) {
    log("adb", "no device attached — skipping port forwarding");
    return null;
  }
  const serial = process.env.ANDROID_SERIAL ?? (devices.length === 1 ? devices[0] : undefined);
  if (!serial) {
    log("adb", `${devices.length} devices attached (${devices.join(", ")}); set ANDROID_SERIAL and rerun`);
    return null;
  }
  for (const port of ports) {
    const { code, output } = await capture("adb", [
      "-s", serial, "reverse", `tcp:${port}`, `tcp:${port}`,
    ]);
    if (code !== 0) {
      log("adb", `could not forward ${port}: ${output}`);
      return null;
    }
  }

  log("adb", `${serial}: forwarded ${ports.join(", ")}`);
  return { serial, ports };
}

/** Finds a working docker, and decides how the container should be networked. */
async function resolveDocker() {
  banner("> Locating Docker");

  const found = await resolveDockerCommand(true);
  if (!found) {
    throw new Error(
      "Docker is not reachable.\n\n" +
        "  The bundler runs as a container, so the engine has to be up.\n" +
        "  In a WSL terminal: `sudo service docker start`.\n" +
        "  If Docker lives inside WSL and this script runs from Windows,\n" +
        "  check that `wsl -- docker info` works.\n\n" +
        "  To bring everything else up without a bundler:\n" +
        "    npm run dev:stack -- --no-bundler",
    );
  }
  docker = { command: found.command, prefix: found.prefix, via: found.via };

  // Docker Desktop keeps its engine in a VM, where --network host does not
  // reach the machine you are sitting at. A plain Linux engine does.
  const network =
    DOCKER_NETWORK_OVERRIDE ??
    (found.os.includes("Docker Desktop") ? "bridge" : "host");

  log(
    "bundler",
    `docker ${found.version} via ${docker.via} · ${found.os || "unknown"} · network ${network}`,
  );
  return network;
}

async function startBundler(chainId, network) {
  banner("> Starting Voltaire (open-source ERC-4337 bundler)");
  const hostNetwork = network === "host";

  const { code: hasImage } = await capture(
    docker.command,
    dockerArgs(["image", "inspect", VOLTAIRE_IMAGE]),
  );
  if (hasImage !== 0) {
    log("bundler", `pulling ${VOLTAIRE_IMAGE} — first run only`);
    await run("bundler", docker.command, dockerArgs(["pull", VOLTAIRE_IMAGE]));
  }

  // Left over from a run that did not shut down cleanly.
  await capture(docker.command, dockerArgs(["rm", "-f", CONTAINER]));
  if (!(await waitForPortFree(BUNDLER_PORT))) {
    throw new Error(
      `port ${BUNDLER_PORT} is still in use after removing ${CONTAINER}.

` +
        `  Something else is holding it. Find it, or pick another port:
` +
        `    npm run dev:stack -- --bundler-port 4338`,
    );
  }

  // With --network host inside WSL2 the container is in the same distro as
  // Anvil, so it reaches the node at the address as given, not at the one
  // Windows had to discover to reach *into* WSL2.
  const nodeUrlInContainer = hostNetwork
    ? REQUESTED_NODE_URL
    : NODE_URL.replace(
        /\/\/(127\.0\.0\.1|localhost|0\.0\.0\.0)/,
        "//host.docker.internal",
      );

  const { code, output } = await capture(docker.command, dockerArgs([
    "run",
    // Detached: Voltaire at --verbose would bury the deploy summary.
    "-d",
    "--name", CONTAINER,
    ...(hostNetwork
      ? ["--network", "host"]
      : [
          "-p", `${BUNDLER_PORT}:${BUNDLER_PORT}`,
          "--add-host", "host.docker.internal:host-gateway",
        ]),
    VOLTAIRE_IMAGE,
    "--bundler_secret", BUNDLER_SECRET,
    // 0.0.0.0 either way: with host networking inside a WSL distro, a
    // loopback-only bind is not reliably reachable from the Windows side.
    "--rpc_url", "0.0.0.0",
    "--rpc_port", String(BUNDLER_PORT),
    "--ethereum_node_url", nodeUrlInContainer,
    "--chain_id", String(chainId),
    // Anvil lacks debug_traceCall with JS tracers, so ERC-7562 checks cannot run.
    "--unsafe",
    "--disable_p2p",
    // Only one EntryPoint exists on this chain; without these Voltaire
    // refuses to start because the other versions are missing.
    "--disable_v6",
    "--disable_entrypoints_code_check",
    "--verbose",
  ]));

  if (code !== 0) throw new Error(`docker run failed:\n${output}`);
  const containerId = output.trim().slice(0, 12);
  log("bundler", `container ${containerId} · node ${nodeUrlInContainer}`);

  try {
    BUNDLER_URL = await waitForRpcAnywhere(BUNDLER_URL, "eth_supportedEntryPoints", 120_000);
  } catch (error) {
    // Detached means the failure is not on screen, so go and fetch it.
    const { output: logs } = await capture(
      docker.command,
      dockerArgs(["logs", "--tail", "40", CONTAINER]),
    );
    const other = hostNetwork ? "bridge" : "host";
    throw new Error(
      `${error instanceof Error ? error.message : String(error)}\n\n` +
        `  Last 40 lines from the container:\n\n${logs}\n\n` +
        `  If it could not reach the node, that is usually Docker networking.\n` +
        `  Try: npm run dev:stack -- --docker-network ${other}`,
    );
  }

  log("bundler", `ready at ${BUNDLER_URL}`);
  log("bundler", `logs: ${logsCommand()}`);

  if (FOLLOW_LOGS) {
    start("bundler", docker.command, dockerArgs(["logs", "-f", CONTAINER]));
  }
}

function writeFrontendEnv(record) {
  fs.writeFileSync(
    path.join(ROOT, "frontend", ".env.local"),
    [
      "# Generated by scripts/dev-stack.mjs. Edits are overwritten on next run.",
      `VITE_CHAIN_ID=${record.chainId}`,
      `VITE_RPC_URL=${publicUrl(NODE_URL)}`,
      `VITE_BUNDLER_URL=${publicUrl(BUNDLER_URL)}`,
      `VITE_ACCOUNT_FACTORY=${record.accountFactory}`,
      `VITE_TRUST_REGISTRY=${record.trustAnchorRegistry}`,
      // Only once it has a deposit and a budget. An empty paymaster fails
      // every operation with AA31 rather than letting the account self-fund,
      // so "deployed" is not the condition worth telling the frontend about.
      `VITE_PAYMASTER=${record.paymasterFunded ? record.paymaster : ""}`,
      "",
    ].join("\n"),
  );
}

async function main() {
  const chainId = await requireNode();
  const network = WANT_BUNDLER ? await resolveDocker() : undefined;

  banner("> Deploying and configuring contracts");
  await run("deploy", IS_WINDOWS ? "npx.cmd" : "npx", [
    "hardhat",
    "run",
    "--network",
    "localhost",
    "scripts/deploy.ts",
  ], {
    cwd: path.join(ROOT, "blockchain"),
    env: { LOCAL_RPC_URL: NODE_URL },
  });

  banner("> Writing frontend/.env.local");
  const recordPath = path.join(ROOT, "blockchain", "deployments", `${chainId}.json`);
  if (!fs.existsSync(recordPath)) {
    throw new Error(`the deploy step wrote no record at ${recordPath}`);
  }
  const record = JSON.parse(fs.readFileSync(recordPath, "utf8"));
  writeFrontendEnv(record);
  log("deploy", `issuer ${record.demoAccountIssuerId} · factory ${record.accountFactory}`);

  if (record.zkVerifierIsMock) {
    log("deploy", "NOTE: MockZkVerifier is deployed — it accepts every proof.");
    log("deploy", "      Run `npm run circuit:verifier` and redeploy for the real one.");
  }

  if (WANT_BUNDLER) await startBundler(chainId, network);

  if (WANT_WEB) {
    banner("> Starting the frontend");
    start("web", IS_WINDOWS ? "npm.cmd" : "npm", ["run", "dev"], {
      cwd: path.join(ROOT, "frontend"),
    });
    await sleep(1500);
  }

  // Last, so every port it forwards is already accepting connections.
  if (WANT_ADB) {
    banner("> Forwarding ports to the Android device");
    const chainPort = Number(new URL(NODE_URL).port || 8545);
    adbReverse = await setupAdbReverse([WEB_PORT, chainPort, BUNDLER_PORT]);

    // adb reverse only forwards a device's 127.0.0.1 to this machine's
    // 127.0.0.1. A WSL2-internal address is invisible to the device.
    if (adbReverse && new URL(NODE_URL).hostname !== "127.0.0.1") {
      log(
        "adb",
        `WARNING: the chain is only reachable at ${NODE_URL}, a WSL2-internal ` +
          `address -- adb reverse cannot forward a device to it, and neither ` +
          `can the device reach it any other way. A physical device or ` +
          `emulator will fail to read the chain until WSL2's localhost ` +
          `forwarding is fixed (see the README's "WSL2 networking" section) ` +
          `and this is rerun.`,
      );
    }
  }

  banner("Stack is up");
  process.stdout.write(
    [
      `  chain     ${NODE_URL}   (chain id ${chainId}, yours — not managed here)`,
      WANT_BUNDLER
        ? `  bundler   ${BUNDLER_URL}   (Voltaire, detached, --unsafe)`
        : "  bundler   not started",
      WANT_WEB ? `  frontend  http://${PUBLIC_HOST}:${WEB_PORT}` : "  frontend  not started",
      "",
      ...(adbReverse
        ? [
            `  In the emulator, open http://localhost:${WEB_PORT}`,
            "  (localhost, not 10.0.2.2 - only a localhost origin is a secure",
            "  context, and without one the prover has no crypto.subtle)",
          ]
        : ["  No Android device attached; nothing forwarded."]),
      "",
      WANT_BUNDLER ? `  ${logsCommand()}` : "",
      "  Ctrl-C stops the frontend and removes the container.",
      "",
    ].filter(Boolean).join("\n"),
  );
}

main().catch((error) => {
  process.stderr.write(`\n${error instanceof Error ? error.message : String(error)}\n\n`);
  shutdown(1);
});
