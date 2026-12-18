import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type { BenchJob, BenchResult } from "./bench-protocol.js";

/**
 * Where a proof is made, for prover-profile.ts, headroom.ts and client-profile.ts:
 *
 *   EXECUTOR=node      a fresh Node process per proof (default)
 *   EXECUTOR=chrome    desktop Chrome on this machine, running bench.html
 *   EXECUTOR=android   Chrome on the Android phone adb can see, running bench.html
 *
 * Browser executors need the frontend dev server running. Results go under
 * benchmark/results/<executor>/<device>/ unless OUT is set.
 */

export interface ProveRequest {
  /** Shown on the device's screen, and in the log. */
  label: string;
  inputsFile: string;
  threads: number;
  target: "evm" | "evm-no-zk";
  /** The shipped circuit, eudi_zkp/target/eudi_zkp.json, when absent. */
  circuitFile?: string;
  /** Where to write { proof, publicInputs } for a verifier to check. */
  proofOut?: string;
  /** Reference-string points; bb.js's default when absent. */
  srsPoints?: number;
  /** Browsers only: prove as a first visit would, with nothing cached. */
  cold?: boolean;
}

export interface Measurement {
  initMs: number;
  witnessMs: number;
  proveMs: number;
  proofBytes: number;
  /** Peak resident memory of what proved: the Node process, or the browser's renderer. */
  maxRssMb: number;
  /** This executor's own columns (`Executor.columns`), filled in. */
  extra: Record<string, string>;
}

/** What a browser job came back with. */
export interface JobOutcome {
  result: BenchResult;
  maxRssMb: number;
  extra: Record<string, string>;
}

/**
 * A proof the device did not make: the page failed, went silent, or was
 * killed. That is a finding to record, where any other error is the
 * harness's own and stops the run.
 */
export class ProveFailure extends Error {
  readonly outcome: string;
  readonly extra: Record<string, string>;

  constructor(outcome: string, message: string, extra: Record<string, string> = {}) {
    super(message);
    this.outcome = outcome;
    this.extra = { ...extra, outcome };
  }
}

export interface Executor {
  name: "node" | "chrome" | "android";
  /** Columns this executor adds to a results file, after the common ones. */
  columns: string[];
  /**
   * Starts a session: checks what the executor needs, and records the
   * machine it measures in the results directory, which it returns -- OUT if
   * set, otherwise a directory for this executor and device under `base`.
   */
  prepare(base: string): Promise<string>;
  /** One line saying what does the proving. */
  describe(): string;
  /** Thread counts to sweep when THREADS is not set, the default first. */
  defaultThreads(): number[];
  prove(request: ProveRequest): Promise<Measurement>;
  /** Browsers only: runs a job as bench.html defines it. */
  runJob?(job: BenchJob): Promise<JobOutcome>;
  /** Undoes whatever prepare() changed. Safe to call when it did not finish. */
  finish(): Promise<void>;
}

export async function executorFromEnv(): Promise<Executor> {
  const name = process.env.EXECUTOR ?? "node";
  switch (name) {
    case "node":
      return nodeExecutor();
    // Loaded on demand: both import this module for ProveFailure.
    case "chrome":
      return (await import("./chrome.js")).chromeExecutor();
    case "android":
      return (await import("./android.js")).androidExecutor();
    default:
      throw new Error(`EXECUTOR=${name}: expected node, chrome or android`);
  }
}

/** Keeps a value from splitting a CSV row. */
export function cell(value: unknown): string {
  return value === undefined || value === null ? "" : String(value).replace(/[,\r\n"]/g, " ");
}

/** A folder name for a machine: "OnePlus KB2003" -> "oneplus-kb2003". */
export function slug(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "unknown";
}

/** Thread counts from `cores` down, halving, ending at one. */
export function halving(cores: number): number[] {
  const counts: number[] = [];
  for (let threads = cores; threads >= 1; threads = Math.floor(threads / 2)) counts.push(threads);
  return counts;
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROVE_ONCE = path.join(HERE, "prove-once.mjs");
const SHIPPED_CIRCUIT = path.resolve(HERE, "../../../eudi_zkp/target/eudi_zkp.json");

/** One fresh Node process per proof, running lib/prove-once.mjs. */
function nodeExecutor(): Executor {
  return {
    name: "node",
    columns: [],

    async prepare(base) {
      return path.resolve(process.env.OUT ?? base);
    },

    describe() {
      const cpus = os.cpus();
      return `${cpus[0]!.model}, ${cpus.length} logical cores, ${(os.totalmem() / 2 ** 30).toFixed(1)} GiB`;
    },

    defaultThreads() {
      return [16, 8, 4, 2, 1];
    },

    async prove(request) {
      const args = [PROVE_ONCE, request.inputsFile, String(request.threads), request.target];
      // prove-once.mjs takes its optional arguments positionally.
      if (request.circuitFile || request.proofOut || request.srsPoints) {
        args.push(request.circuitFile ?? SHIPPED_CIRCUIT, request.proofOut ?? "");
        if (request.srsPoints) args.push(String(request.srsPoints));
      }
      const child = spawnSync(process.execPath, args, {
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024,
      });
      const last = child.stdout.trim().split("\n").at(-1) ?? "";
      if (child.status !== 0 || !last.startsWith("{")) {
        throw new Error(
          `prove-once failed for ${request.label} (${child.status}):\n${child.stderr}\n${child.stdout}`,
        );
      }
      return { ...JSON.parse(last), extra: {} };
    },

    async finish() {},
  };
}
