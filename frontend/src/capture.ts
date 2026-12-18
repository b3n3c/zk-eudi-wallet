import { environment } from "./timing.js";

/**
 * Records everything one transfer produced (operation, wallet request and
 * response, circuit inputs, proof, transaction) into one folder, which the dev
 * server writes to docs/real-pid/captures/<run>/. Holds identity data in the
 * clear, so only use it with a test PID. Builds record nothing.
 */

interface Capture {
  run: string;
  startedAt: string;
  files: string[];
}

let current: Capture | undefined;

/** Starts a capture. Only a transfer does; opening the wallet is not one. */
export function beginCapture(): void {
  if (!import.meta.env.DEV) return;
  const startedAt = new Date().toISOString();
  // Sortable, and legal as a folder name on Windows: 2026-09-29T14-03-12Z.
  const run = startedAt.replace(/\.\d+Z$/, "Z").replace(/:/g, "-");
  current = { run, startedAt, files: [] };
}

/** Whether a capture is in progress, for work done only to record it. */
export function capturing(): boolean {
  return current !== undefined;
}

/**
 * Adds one file to the capture in progress; outside one it does nothing.
 * Strings are written as they are, anything else as JSON.
 */
export function capture(name: string, content: unknown): void {
  const run = current;
  if (!run) return;
  run.files.push(name);
  const body =
    typeof content === "string"
      ? content
      : `${JSON.stringify(content, readable, 2)}\n`;
  void fetch(`/__dev/capture/bundle/${run.run}/${name}`, {
    method: "POST",
    body,
  }).catch(() => {
    // No dev server to tell. Not worth troubling the holder over.
  });
}

/** Ends the capture in progress with a manifest of what it holds. */
export async function endCapture(summary: Record<string, unknown>): Promise<void> {
  const run = current;
  if (!run) return;
  const files = [...run.files];
  capture("manifest.json", {
    startedAt: run.startedAt,
    endedAt: new Date().toISOString(),
    ...summary,
    ...(await environment()),
    files,
  });
  current = undefined;
}

/** JSON has no bigint or byte arrays; write them the way a reader expects. */
function readable(_key: string, value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) {
    return `0x${Array.from(value, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }
  return value;
}
