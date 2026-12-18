import { spawn } from "node:child_process";
import process from "node:process";

/** Helpers shared by the dev-stack scripts. */

export const IS_WINDOWS = process.platform === "win32";

const RESET = "[0m";
const BOLD = "[1m";

/** `--flag` presence and `--name <value>` lookups over `process.argv`. */
export function parseArgs(argv = process.argv.slice(2)) {
  return {
    flag: (name) => argv.includes(name),
    value: (name, fallback) => {
      const at = argv.indexOf(name);
      return at >= 0 && argv[at + 1] ? argv[at + 1] : fallback;
    },
  };
}

/** A prefixed, coloured line writer: `service │ text`. */
export function makeLogger(colours) {
  return (service, line) => {
    const tag = `${colours[service] ?? ""}${service.padEnd(7)}${RESET}`;
    for (const part of String(line).replace(/\s+$/, "").split("\n")) {
      process.stdout.write(`${tag} │ ${part}\n`);
    }
  };
}

export function banner(line) {
  process.stdout.write(`\n${BOLD}${line}${RESET}\n`);
}

/** Runs a command quietly and resolves with { code, output }. Never rejects. */
export function capture(command, args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { shell: options.shell ?? IS_WINDOWS });
    let output = "";
    child.stdout?.on("data", (chunk) => (output += chunk));
    child.stderr?.on("data", (chunk) => (output += chunk));
    child.on("exit", (code) => resolve({ code, output: output.trim() }));
    child.on("error", () => resolve({ code: 1, output: "" }));
  });
}

/** Feeds a child's stdout and stderr to `onLine`, one complete line at a time. */
export function forwardLines(child, onLine) {
  for (const stream of [child.stdout, child.stderr]) {
    let buffer = "";
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) if (line.trim()) onLine(line);
    });
  }
}

/**
 * One serial per attached Android device in the `device` state. Wireless
 * debugging lists a phone twice, so duplicates are collapsed.
 */
export async function adbDevices() {
  const listed = await capture("adb", ["devices"]);
  if (listed.code !== 0) return null;
  const serials = listed.output
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.trim().split(/\s+/))
    .filter(([serial, state]) => serial && state === "device")
    .map(([serial]) => serial);

  const phones = new Map();
  for (const serial of serials) {
    const { code, output } = await capture("adb", ["-s", serial, "shell", "getprop", "ro.serialno"]);
    const id = (code === 0 && output) || serial;
    if (!phones.has(id)) phones.set(id, serial);
  }
  return [...phones.values()];
}

/**
 * Finds a working docker: directly, or via `wsl -- docker` for the common
 * setup of Docker living inside a WSL distro with nothing on the Windows PATH.
 * The Windows shim exits 0 even without an engine, so judge by the output.
 */
export async function resolveDockerCommand(extraInfo = false) {
  const probe = (field) => ["info", "--format", "{{." + field + "}}"];
  const lastLine = (text) => text.split(/\r?\n/).pop().trim();

  const attempt = async (command, prefix) => {
    const version = await capture(command, [...prefix, ...probe("ServerVersion")]);
    const reported = lastLine(version.output);
    if (version.code !== 0 || !/^\d+\.\d+/.test(reported)) return null;
    if (!extraInfo) return { version: reported, os: "" };

    const os = await capture(command, [...prefix, ...probe("OperatingSystem")]);
    return { version: reported, os: os.code === 0 ? lastLine(os.output) : "" };
  };

  let found = await attempt("docker", []);
  if (found) return { command: "docker", prefix: [], via: "direct", ...found };

  if (IS_WINDOWS) {
    found = await attempt("wsl", ["--", "docker"]);
    if (found) return { command: "wsl", prefix: ["--", "docker"], via: "wsl", ...found };
  }
  return null;
}
