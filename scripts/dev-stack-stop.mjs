#!/usr/bin/env node
/**
 * Stops whatever `dev-stack.mjs` left running, found by listening port and
 * container name. The Anvil node is never touched.
 *
 *   node scripts/dev-stack-stop.mjs [--no-bundler] [--no-web] [--no-adb] [--web-port <n>]
 */
import process from "node:process";

import {
  IS_WINDOWS,
  adbDevices,
  banner,
  capture,
  makeLogger,
  parseArgs,
  resolveDockerCommand,
} from "./lib/cli.mjs";

const CONTAINER = "zk-eudi-bundler";

const { flag, value } = parseArgs();
const WANT_BUNDLER = !flag("--no-bundler");
const WANT_WEB = !flag("--no-web");
const WANT_ADB = !flag("--no-adb");
const WEB_PORT = Number(value("--web-port", "3000"));

const log = makeLogger({
  bundler: "[33m",
  web: "[32m",
  adb: "[36m",
});

async function stopBundler() {
  banner("> Bundler container");
  const docker = await resolveDockerCommand();
  if (!docker) {
    log("bundler", "Docker is not reachable — nothing to remove here");
    return;
  }

  const { code, output } = await capture(docker.command, [
    ...docker.prefix,
    "rm",
    "-f",
    CONTAINER,
  ]);
  if (code === 0 && output.trim() === CONTAINER) {
    log("bundler", `removed container ${CONTAINER}`);
  } else if (/no such container/i.test(output)) {
    log("bundler", `${CONTAINER} was not running`);
  } else {
    log("bundler", `docker rm -f ${CONTAINER} — ${output || `exit ${code}`}`);
  }
}

/** PIDs of every process with a TCP socket LISTENING on `port`. */
async function pidsListeningOn(port) {
  if (IS_WINDOWS) {
    const { output } = await capture("netstat", ["-ano"]);
    const pids = new Set();
    for (const line of output.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;
      const [proto, local, , state, pid] = parts;
      if (proto !== "TCP" || state !== "LISTENING") continue;
      if (local.split(":").pop() !== String(port)) continue;
      pids.add(pid);
    }
    return [...pids];
  }

  // lsof prints one PID per line with -t; nothing listening exits non-zero.
  const { output } = await capture("lsof", [`-i:${port}`, "-sTCP:LISTEN", "-t"]);
  return output.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function killPid(pid) {
  return IS_WINDOWS
    ? capture("taskkill", ["/pid", pid, "/T", "/F"])
    : capture("kill", ["-9", pid]);
}

async function stopWeb() {
  banner("> Frontend dev server");
  const pids = await pidsListeningOn(WEB_PORT);
  if (pids.length === 0) {
    log("web", `nothing listening on :${WEB_PORT}`);
    return;
  }
  for (const pid of pids) {
    const { code } = await killPid(pid);
    log("web", code === 0 ? `stopped pid ${pid} (port ${WEB_PORT})` : `could not stop pid ${pid}`);
  }
}

/** `--remove-all` clears every reverse mapping; this project's use of adb reverse is entirely dev-stack's. */
async function stopAdb() {
  banner("> adb port forwarding");
  const devices = await adbDevices();
  if (devices === null) {
    log("adb", "adb not found — skipping");
    return;
  }
  if (devices.length === 0) {
    log("adb", "no device attached — nothing to remove");
    return;
  }

  for (const serial of devices) {
    const { code, output } = await capture("adb", ["-s", serial, "reverse", "--remove-all"]);
    log("adb", code === 0 ? `${serial}: cleared` : `${serial}: ${output || `exit ${code}`}`);
  }
}

async function main() {
  if (WANT_BUNDLER) await stopBundler();
  if (WANT_WEB) await stopWeb();
  if (WANT_ADB) await stopAdb();

  process.stdout.write(
    "\nThe node is still running — dev-stack never managed it, and neither does this.\n\n",
  );
}

main();
