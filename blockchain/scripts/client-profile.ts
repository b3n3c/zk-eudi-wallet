import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  computeNullifier,
  locateIdentity,
  toHex32,
  witnessFor,
} from "@zk-eudi/proof-inputs";

import type { Argon2Job } from "./lib/bench-protocol.js";
import { pageColumns, proveJob } from "./lib/bench-broker.js";
import { attachKeyBinding, createSyntheticCredential } from "./lib/credential.js";
import {
  executorFromEnv,
  ProveFailure,
  type Executor,
  type JobOutcome,
} from "./lib/executors.js";

/**
 * Measures the holder's device beyond one proof, in a browser
 * (EXECUTOR=android or EXECUTOR=chrome; see lib/executors.ts):
 *
 *   sustained   SUSTAINED proofs back to back in one page, as the device heats up
 *   argon2      the Argon2id passphrase stretch and the Poseidon2 commitment
 *
 *   EXECUTOR=android npx hardhat run scripts/client-profile.ts
 *   EXECUTOR=android MEASURE=argon2 ARGON2_RUNS=10 npx hardhat run scripts/client-profile.ts
 *
 * Writes sustained.csv and client.csv beside the executor's prover.csv.
 */

const MEASURE = (process.env.MEASURE ?? "sustained,argon2").split(",").map((m) => m.trim());
const SUSTAINED = Number(process.env.SUSTAINED ?? 10);
const ARGON2_RUNS = Number(process.env.ARGON2_RUNS ?? 5);
const THREADS = process.env.THREADS ? Number(process.env.THREADS) : undefined;
const OUT_BASE = "../benchmark/results";

const PASSPHRASE = toHex32(0x1234n);
const IDENTITY_SECRET = toHex32(0x5678n);

const say = (line = "") => fs.writeSync(1, `${line}\n`);

async function main() {
  const executor = await executorFromEnv();
  try {
    await measure(executor);
  } finally {
    await executor.finish();
  }
}

async function measure(executor: Executor) {
  if (!executor.runJob) {
    throw new Error(
      "client-profile.ts measures a browser: set EXECUTOR=android or EXECUTOR=chrome. " +
        "Node's warm proving is benchmark.ts's timing.csv.",
    );
  }
  const outDir = await executor.prepare(OUT_BASE);
  const threads = THREADS ?? executor.defaultThreads()[0]!;
  say(executor.describe());

  const credential = await createSyntheticCredential();
  const userOpHash = toHex32(0xabcdn);
  const presentation = attachKeyBinding({
    presentation: credential.presentation,
    holderKey: credential.holderKey.privateKey,
    nonce: userOpHash.slice(2),
  });

  if (MEASURE.includes("sustained")) {
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-eudi-client-"));
    const inputsFile = path.join(workDir, "synthetic.json");
    const { inputs } = await witnessFor({
      presentation,
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier: await computeNullifier(IDENTITY_SECRET, userOpHash),
      identitySecret: IDENTITY_SECRET,
      passphrase: PASSPHRASE,
    });
    fs.writeFileSync(inputsFile, JSON.stringify(inputs));
    try {
      await sustained(executor, outDir, inputsFile, threads);
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }

  if (MEASURE.includes("argon2")) {
    const located = await locateIdentity({ presentation });
    await argon2(executor, outDir, {
      kind: "argon2",
      label: `Argon2id, ${ARGON2_RUNS} times`,
      repeat: ARGON2_RUNS,
      passphrase: "correct horse battery staple",
      identityValue: located.identityValue,
      identityJsonLength: located.identityJsonLength,
    });
  }
}

async function sustained(executor: Executor, outDir: string, inputsFile: string, threads: number) {
  say(`\nSustained: ${SUSTAINED} proofs in a row, ${threads} threads, one page`);
  const job = proveJob(
    { label: `${SUSTAINED} proofs in a row, ${threads} threads`, inputsFile, threads, target: "evm" },
    SUSTAINED,
  );

  const header = ["run", "witness_ms", "prove_ms", "offset_ms", "init_ms", "max_rss_mb", ...executor.columns];
  const rows: string[][] = [];
  const outcome = await attempt(() => executor.runJob!(job));
  if ("failure" in outcome) {
    say(`  FAILED, ${outcome.failure.outcome}: ${outcome.failure.message}`);
    rows.push(["", "", "", "", "", "", ...executor.columns.map((c) => outcome.failure.extra[c] ?? "")]);
  } else {
    const { result, maxRssMb, extra } = outcome;
    const columns: Record<string, string> = {
      ...extra,
      ...pageColumns(result),
      cold: "0",
      outcome: result.ok ? "ok" : "error",
    };
    if (!result.ok) say(`  FAILED: ${result.error}`);
    const first = result.runs?.[0]?.startedAt ?? 0;
    for (const [index, run] of (result.runs ?? []).entries()) {
      rows.push([
        String(index + 1),
        String(run.witnessMs),
        String(run.proveMs),
        String(run.startedAt - first),
        String(result.init?.totalMs ?? ""),
        String(maxRssMb),
        ...executor.columns.map((c) => columns[c] ?? ""),
      ]);
      say(`  proof ${index + 1}/${SUSTAINED}  prove ${String(run.proveMs).padStart(6)} ms`);
    }
  }
  write(outDir, "sustained.csv", header, rows);
}

async function argon2(executor: Executor, outDir: string, job: Argon2Job) {
  say(`\nArgon2id at 19 MiB, ${ARGON2_RUNS} times, then the Poseidon2 commitment`);
  const header = ["measure", "run", "ms", ...executor.columns];
  const rows: string[][] = [];
  const outcome = await attempt(() => executor.runJob!(job));
  if ("failure" in outcome) {
    say(`  FAILED, ${outcome.failure.outcome}: ${outcome.failure.message}`);
    rows.push(["", "", "", ...executor.columns.map((c) => outcome.failure.extra[c] ?? "")]);
  } else {
    const { result, extra } = outcome;
    const columns: Record<string, string> = {
      ...extra,
      ...pageColumns(result),
      cold: "0",
      outcome: result.ok ? "ok" : "error",
    };
    const measured = result.argon2;
    if (!result.ok || !measured) say(`  FAILED: ${result.error}`);
    const row = (measure: string, run: number, ms: number) => [
      measure,
      String(run),
      String(ms),
      ...executor.columns.map((c) => columns[c] ?? ""),
    ];
    for (const [index, ms] of (measured?.argon2Ms ?? []).entries()) {
      rows.push(row("argon2id", index + 1, ms));
      say(`  Argon2id ${index + 1}/${ARGON2_RUNS}  ${ms} ms`);
    }
    if (measured) {
      rows.push(row("commitment-first", 1, measured.commitmentFirstMs));
      rows.push(row("commitment-warm", 1, measured.commitmentWarmMs));
      say(
        `  commitment  ${measured.commitmentFirstMs} ms the first time (starting bb.js), ` +
          `${measured.commitmentWarmMs} ms after`,
      );
    }
  }
  write(outDir, "client.csv", header, rows);
}

/** A browser that fails a job is a result; anything else stops the run. */
async function attempt(job: () => Promise<JobOutcome>): Promise<JobOutcome | { failure: ProveFailure }> {
  try {
    return await job();
  } catch (error) {
    if (error instanceof ProveFailure) return { failure: error };
    throw error;
  }
}

function write(outDir: string, name: string, header: string[], rows: string[][]) {
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, name),
    [header.join(","), ...rows.map((r) => r.join(","))].join("\n") + "\n",
  );
  say(`Wrote ${path.join(outDir, name)}`);
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
