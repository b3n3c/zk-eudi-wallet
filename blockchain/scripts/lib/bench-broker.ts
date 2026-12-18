import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type {
  BenchJob,
  BenchResult,
  JobStatus,
  ProveJob,
} from "./bench-protocol.js";
import {
  cell,
  ProveFailure,
  type JobOutcome,
  type Measurement,
  type ProveRequest,
} from "./executors.js";

/**
 * This machine's end of bench.html's broker (frontend/vite-plugins/bench.ts),
 * shared by the executors that prove in a browser.
 */

const SHIPPED_CIRCUIT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../eudi_zkp/target/eudi_zkp.json",
);

/** Columns every browser executor fills, mostly from what the page reports. */
export const PAGE_COLUMNS = [
  "executor",
  "device",
  "browser",
  "threads_effective",
  "max_memory_pages",
  "init_wasm_ms",
  "init_srs_ms",
  "srs_warm",
  "cold",
  "hidden",
  "rss_source",
  "outcome",
];

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const limit = (name: string, seconds: number) => Number(process.env[name] ?? seconds) * 1000;

export class Broker {
  readonly base: string;

  constructor(base = process.env.BENCH_URL ?? "http://127.0.0.1:3000") {
    this.base = base.replace(/\/+$/, "");
  }

  /**
   * The page as a browser must open it: on localhost, the one origin short of
   * https that is a secure context. `adb reverse` makes that true on a phone.
   */
  pageUrl(id: string): string {
    return `http://localhost:${this.port}/bench.html?job=${id}`;
  }

  get port(): number {
    return Number(new URL(this.base).port || 80);
  }

  async ping(): Promise<void> {
    try {
      if ((await fetch(`${this.base}/__bench/ping`)).ok) return;
    } catch {
      // Reported below.
    }
    throw new Error(
      `Nothing answers at ${this.base}/__bench. The bench page and its broker are ` +
        `part of the frontend's dev server: start it from the repository root with ` +
        `\`npm run dev\` (or \`npm run dev:stack\`), or point BENCH_URL at it.`,
    );
  }

  async submit(job: BenchJob): Promise<string> {
    const response = await fetch(`${this.base}/__bench/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(job),
    });
    if (!response.ok) {
      throw new Error(`submitting "${job.label}": ${response.status} ${await response.text()}`);
    }
    return ((await response.json()) as { id: string }).id;
  }

  async status(id: string): Promise<JobStatus> {
    const response = await fetch(`${this.base}/__bench/jobs/${id}`);
    if (!response.ok) {
      throw new Error(`job ${id}: ${response.status} ${await response.text()} (did the dev server restart?)`);
    }
    return (await response.json()) as JobStatus;
  }

  /** Frees the job's circuit and inputs, which the broker holds in memory. */
  async remove(id: string): Promise<void> {
    await fetch(`${this.base}/__bench/jobs/${id}`, { method: "DELETE" }).catch(() => {});
  }

  /**
   * Waits for a page to claim the job and finish it. A page that never
   * claims it, stops reporting, or runs past the limit is a ProveFailure: the
   * renderer was killed, or the page lost its way back to this machine.
   * `onTick` runs about once a second meanwhile, to keep that way open.
   */
  async wait(
    id: string,
    onPhase?: (phase: string) => void,
    onTick?: () => void,
  ): Promise<BenchResult> {
    const claimLimit = limit("CLAIM_TIMEOUT_S", 120);
    const silenceLimit = limit("SILENCE_TIMEOUT_S", 180);
    const jobLimit = limit("JOB_TIMEOUT_S", 3600);
    const started = Date.now();
    let phase: string | undefined;

    for (;;) {
      const status = await this.status(id);
      if (status.state === "done" && status.result) return status.result;
      if (status.phase && status.phase !== phase) {
        phase = status.phase;
        onPhase?.(phase);
      }

      const elapsed = Date.now() - started;
      if (status.state === "queued" && elapsed > claimLimit) {
        throw new ProveFailure(
          "not-claimed",
          `no page claimed the job within ${claimLimit / 1000} s`,
        );
      }
      if (status.state === "claimed" && (status.silentMs ?? 0) > silenceLimit) {
        throw new ProveFailure(
          "silent",
          `the page stopped reporting ${Math.round((status.silentMs ?? 0) / 1000)} s ago, ` +
            `during "${phase ?? "start-up"}"`,
        );
      }
      if (elapsed > jobLimit) {
        throw new ProveFailure("timeout", `the job ran past ${jobLimit / 1000} s`);
      }
      onTick?.();
      await sleep(1000);
    }
  }
}

/** A proof request as a job for the page, with its circuit and inputs inline. */
export function proveJob(request: ProveRequest, repeat = 1): ProveJob {
  const maxMemoryPages = Number(process.env.MAX_MEMORY_PAGES ?? 0);
  return {
    kind: "prove",
    label: request.label,
    circuit: JSON.parse(fs.readFileSync(request.circuitFile ?? SHIPPED_CIRCUIT, "utf8")),
    inputs: JSON.parse(fs.readFileSync(request.inputsFile, "utf8")),
    threads: request.threads,
    target: request.target,
    repeat,
    ...(request.srsPoints ? { srsPoints: request.srsPoints } : {}),
    ...(maxMemoryPages > 0 ? { maxMemoryPages } : {}),
    ...(request.cold ? { cold: true } : {}),
    ...(request.proofOut ? { returnProof: true } : {}),
  };
}

export function pageColumns(result: BenchResult): Record<string, string> {
  const init = result.init;
  return {
    browser: cell(result.env.browser),
    threads_effective: cell(init?.threads),
    max_memory_pages: cell(init?.maxMemoryPages),
    init_wasm_ms: cell(init?.wasmMs),
    init_srs_ms: cell(init?.srsMs),
    srs_warm: init ? (init.srsWarm ? "1" : "0") : "",
    hidden: result.hiddenDuringRun ? "1" : "0",
  };
}

/**
 * Proves one request through a browser executor's `runJob`, and hands back
 * what prove-once.mjs would have printed.
 */
export async function proveInBrowser(
  request: ProveRequest,
  runJob: (job: BenchJob) => Promise<JobOutcome>,
): Promise<Measurement> {
  const cold = request.cold ? "1" : "0";
  let outcome: JobOutcome;
  try {
    outcome = await runJob(proveJob(request));
  } catch (error) {
    if (error instanceof ProveFailure) {
      throw new ProveFailure(error.outcome, error.message, { ...error.extra, cold });
    }
    throw error;
  }

  const { result, maxRssMb, extra } = outcome;
  const columns = { ...extra, ...pageColumns(result), cold };
  if (!result.ok) {
    throw new ProveFailure("error", result.error ?? "the page reported a failure", columns);
  }
  const run = result.runs?.[0];
  if (!run || !result.init) throw new Error(`${request.label}: the page reported no proof`);

  const started = result.init.threads;
  if (started !== undefined && started !== request.threads) {
    fs.writeSync(
      2,
      `  WARNING: asked for ${request.threads} threads and bb.js started ${started}` +
        (result.env.crossOriginIsolated ? "\n" : ": the page is not cross-origin isolated\n"),
    );
  }

  if (request.proofOut) {
    fs.writeFileSync(
      request.proofOut,
      JSON.stringify({ proof: run.proof, publicInputs: run.publicInputs }),
    );
  }

  return {
    initMs: result.init.totalMs,
    witnessMs: run.witnessMs,
    proveMs: run.proveMs,
    proofBytes: run.proofBytes,
    maxRssMb,
    extra: { ...columns, outcome: "ok" },
  };
}
