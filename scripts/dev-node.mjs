#!/usr/bin/env node
/**
 * Starts the Anvil node the stack runs on and checks it is reachable.
 *
 *   node scripts/dev-node.mjs [--port <n>] [--chain-id <n>] [--no-check]
 *
 * On Windows it runs Anvil inside WSL2, makes sure it is Foundry's `anvil`
 * rather than a same-named CLI, and diagnoses WSL2 port-forwarding failures.
 */
import { spawn } from "node:child_process";
import process from "node:process";

import { IS_WINDOWS, banner, capture, forwardLines, parseArgs } from "./lib/cli.mjs";

const { flag, value } = parseArgs();
const PORT = Number(value("--port", "8545"));
const CHAIN_ID = Number(value("--chain-id", "31337"));
const WANT_CHECK = !flag("--no-check");

const STACK_PORTS = [3000, 4337, PORT];

const TAG = "[34mnode   [0m";

function log(line) {
  for (const part of String(line).replace(/\s+$/, "").split("\n")) {
    process.stdout.write(`${TAG} │ ${part}\n`);
  }
}

/**
 * Runs a shell snippet where Anvil lives: inside WSL on Windows, locally elsewhere.
 * `bash -lc` so a PATH set in `~/.profile` is visible; `~/.bashrc` returns early.
 */
function shell(script) {
  return IS_WINDOWS
    ? capture("wsl.exe", ["-e", "bash", "-lc", script], { shell: false })
    : capture("bash", ["-lc", script], { shell: false });
}

/**
 * The path to a real Foundry `anvil`, or null with what was found instead.
 * Candidates are asked to identify themselves: Foundry's prints
 * `anvil Version: …`, the Anvil Works CLI prints a Node stack trace.
 */
async function resolveAnvil() {
  const probe = `
    for candidate in "$HOME/.foundry/bin/anvil" anvil; do
      path=$(command -v "$candidate" 2>/dev/null) || continue
      version=$("$path" --version 2>&1 | head -1)
      case "$version" in
        anvil*) printf 'ok\\n%s\\n%s\\n' "$path" "$version"; exit 0 ;;
      esac
    done
    printf 'no\\n%s\\n' "$(command -v anvil 2>/dev/null)"
    exit 0
  `;

  const { output } = await shell(probe);
  const [status, path, version] = output.split(/\r?\n/).map((l) => l.trim());
  if (status === "ok") return { path, version };
  return { path: null, impostor: path || null };
}

/** Whether `port` answers `eth_chainId` from *this* process. */
async function answers(port, timeoutMs = 1500) {
  try {
    const response = await fetch(`http://127.0.0.1:${port}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId" }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    return response.ok;
  } catch {
    return false;
  }
}

/**
 * Explains why `127.0.0.1:<port>` on Windows may not reach WSL2: if Windows has
 * claimed the port as an ephemeral source port, the forwarder's bind fails silently.
 */
async function diagnosePort(port) {
  if (!IS_WINDOWS) return null;

  const dynamic = await capture("netsh", ["int", "ipv4", "show", "dynamicport", "tcp"], { shell: false });
  const start = Number(dynamic.output.match(/Start Port\s*:\s*(\d+)/)?.[1]);
  const count = Number(dynamic.output.match(/Number of Ports\s*:\s*(\d+)/)?.[1]);
  if (!Number.isInteger(start) || !Number.isInteger(count)) return null;

  const end = start + count - 1;
  if (port < start || port > end) return null;

  const excluded = await capture("netsh", [
    "int", "ipv4", "show", "excludedportrange", "protocol=tcp",
  ], { shell: false });
  const isReserved = (candidate) =>
    [...excluded.output.matchAll(/^\s*(\d+)\s+(\d+)/gm)].some(
      ([, from, to]) => candidate >= Number(from) && candidate <= Number(to),
    );

  const unreserved = STACK_PORTS.filter((p) => p >= start && p <= end && !isReserved(p));
  if (unreserved.length === 0) return null;

  return [
    `Windows hands out ephemeral ports from ${start}-${end}, which covers ` +
      `${unreserved.join(", ")}.`,
    "",
    "  While Windows is borrowing one of those for an outbound connection,",
    "  nothing else can bind it -- including the forwarder that makes a port",
    "  bound inside WSL2 answer on 127.0.0.1 here. That forwarder does not",
    "  report the failure, so the port simply stops reaching WSL2 for as long",
    "  as the borrowed one is held, then starts working again by itself.",
    "",
    "  Reserving them takes the ports out of that pool for good. In an",
    "  Administrator prompt, with nothing currently listening on them:",
    "",
    ...unreserved.map(
      (p) =>
        `    netsh int ipv4 add excludedportrange protocol=tcp startport=${p} numberofports=1`,
    ),
    "",
    "  The reservations survive reboots. `netsh int ipv4 show excludedportrange",
    "  protocol=tcp` lists them.",
  ].join("\n");
}

let child = null;
let shuttingDown = false;

function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  banner("Stopping the node…");

  if (child?.pid) {
    if (IS_WINDOWS) {
      // The wsl.exe relay has been known to outlive its child, so also ask
      // inside the distro, narrowed to the port this script started.
      spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
      spawn("wsl.exe", ["-e", "pkill", "-f", `anvil.*--port ${PORT}`], { stdio: "ignore" });
    } else {
      child.kill("SIGTERM");
    }
  }

  setTimeout(() => process.exit(code), 500);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

async function main() {
  banner("> Locating Anvil");

  if (await answers(PORT)) {
    throw new Error(
      `Something is already answering JSON-RPC on 127.0.0.1:${PORT}.\n\n` +
        `  That is probably the node you wanted. Leave it running and start\n` +
        `  the rest of the stack in another terminal:\n\n` +
        `    npm run dev:stack\n\n` +
        `  Or pick another port here: npm run dev:node -- --port 8546`,
    );
  }

  const { path, version, impostor } = await resolveAnvil();
  if (!path) {
    throw new Error(
      `No Foundry \`anvil\` found${IS_WINDOWS ? " inside WSL" : ""}.\n\n` +
        (impostor
          ? `  There *is* an \`anvil\` on the PATH, at\n` +
            `    ${impostor}\n` +
            `  but it does not identify itself as Foundry's. If that path looks\n` +
            `  like a Windows one, WSL inherited it from the Windows PATH --\n` +
            `  the Anvil Works CLI installs a program of the same name, and it\n` +
            `  answers \`anvil --host 0.0.0.0\` with "unknown option '--host'".\n\n` +
            `  Foundry's own directory has to come *first*. In ~/.profile\n` +
            `  (not ~/.bashrc -- that returns early for non-interactive shells):\n\n` +
            `    export PATH="$HOME/.foundry/bin:$PATH"\n\n`
          : `  Install it with foundryup:\n\n` +
            `    curl -L https://foundry.paradigm.xyz | bash && foundryup\n\n`) +
        `  Then reopen the shell and check: anvil --version`,
    );
  }

  log(`${path} · ${version}`);

  banner("> Starting the node");
  const command = [
    JSON.stringify(path),
    // 0.0.0.0: inside WSL2 a loopback-only bind is not reachable from Windows.
    "--host 0.0.0.0",
    `--port ${PORT}`,
    `--chain-id ${CHAIN_ID}`,
  ].join(" ");

  child = IS_WINDOWS
    ? spawn("wsl.exe", ["-e", "bash", "-lc", command], { stdio: ["ignore", "pipe", "pipe"] })
    : spawn("bash", ["-lc", command], { stdio: ["ignore", "pipe", "pipe"] });

  forwardLines(child, log);

  child.on("exit", (code, signal) => {
    if (shuttingDown) return;
    log(`anvil exited (${signal ?? `code ${code}`})`);
    process.exit(code ?? 1);
  });

  if (!WANT_CHECK) return;

  const deadline = Date.now() + 10_000;
  let reachable = false;
  while (Date.now() < deadline && !shuttingDown) {
    if (await answers(PORT)) {
      reachable = true;
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 400));
  }

  banner(reachable ? "Node is up" : "Node is up, but this machine cannot reach it");
  if (reachable) {
    process.stdout.write(
      [
        `  chain     http://127.0.0.1:${PORT}   (chain id ${CHAIN_ID})`,
        "",
        "  Next, in another terminal:  npm run dev:stack",
        "  Ctrl-C here stops the node.",
        "",
      ].join("\n"),
    );
    return;
  }

  const diagnosis = await diagnosePort(PORT);
  process.stdout.write(
    [
      `  Anvil is listening on 0.0.0.0:${PORT} inside WSL2, but 127.0.0.1:${PORT}`,
      "  does not answer from Windows, so WSL2's localhost forwarding is not",
      "  carrying this port.",
      "",
      ...(diagnosis ? [`  ${diagnosis}`, ""] : []),
      "  `dev:stack` will still find the node -- it asks WSL for its own",
      "  address and uses that instead -- but a phone or emulator cannot:",
      "  `adb reverse` only ever forwards to this machine's 127.0.0.1, and a",
      "  WSL2 address is NAT-only and invisible from the device. Fix the",
      "  forwarding before running anything on real hardware.",
      "",
      '  See the README\'s "WSL2 networking" section.',
      "",
    ].join("\n"),
  );
}

main().catch((error) => {
  process.stderr.write(`\n${error instanceof Error ? error.message : String(error)}\n\n`);
  shutdown(1);
});
