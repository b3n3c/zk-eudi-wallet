import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  locateKeyBinding,
  parseSdJwtVc,
  toHex32,
  witnessFor,
} from "@zk-eudi/proof-inputs";

import { issuerKeyFromX5c } from "./lib/chain.js";
import { attachKeyBinding, createSyntheticCredential } from "./lib/credential.js";
import {
  executorFromEnv,
  ProveFailure,
  type Executor,
  type Measurement,
} from "./lib/executors.js";

/**
 * Measures what proving costs the holder's device:
 *
 *   threads      proving time from 16 cores down to 1
 *   memory       the prover's peak resident memory, which gets browser tabs killed
 *   credential   a real PID against the synthetic one (the circuit is fixed-size)
 *
 * plus the non-zero-knowledge flavour. Each measurement runs in a fresh process
 * (`lib/prove-once.mjs`), with initialisation timed separately; configurations
 * take turns so thermal drift is spread across all of them.
 *
 *   npx hardhat run scripts/prover-profile.ts
 *   RUNS=5 THREADS=16,8,4,2,1 npx hardhat run scripts/prover-profile.ts
 *   EXECUTOR=android RUNS=5 npx hardhat run scripts/prover-profile.ts
 *
 * Browser executors (lib/executors.ts) also prove once with nothing cached.
 * Rows are written as measured; RESUME=1 continues a cut-short session. The real
 * credential is read from blockchain/presentation.txt, if present.
 */

const RUNS = Number(process.env.RUNS ?? 3);
const RESUME = process.env.RESUME === "1";
const THREADS = process.env.THREADS?.split(",")
  .map((n) => Number(n.trim()))
  .filter((n) => n > 0);
const OUT_BASE = "../benchmark/results";
const PRESENTATION_FILE = process.env.PRESENTATION_FILE ?? "./presentation.txt";

const PASSPHRASE = toHex32(0x1234n);
const IDENTITY_SECRET = toHex32(0x5678n);

const say = (line = "") => fs.writeSync(1, `${line}\n`);

type Credential = { name: string; file: string; signedBytes: number };

type Configuration = {
  credential: Credential;
  target: "evm" | "evm-no-zk";
  threads: number;
  /** Browsers only: nothing cached, as on a first visit. */
  cold?: boolean;
};

/** Circuit inputs for one operation, as `Noir.execute` takes them. */
async function inputsFor(presentation: string, userOpHash: string, qx: string, qy: string) {
  const { inputs } = await witnessFor({
    presentation,
    userOpHash,
    issuerQx: qx,
    issuerQy: qy,
    nullifier: await computeNullifier(IDENTITY_SECRET, userOpHash),
    identitySecret: IDENTITY_SECRET,
    passphrase: PASSPHRASE,
  });
  return inputs;
}

const median = (values: number[]) => {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
};

async function main() {
  const executor = await executorFromEnv();
  try {
    await measure(executor);
  } finally {
    await executor.finish();
  }
}

async function measure(executor: Executor) {
  const outDir = await executor.prepare(OUT_BASE);
  const threads = THREADS ?? executor.defaultThreads();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-eudi-prover-"));
  // Holds the real PID's circuit inputs, so it goes however the run ends.
  process.once("exit", () => fs.rmSync(workDir, { recursive: true, force: true }));

  // The synthetic credential, key-bound to a fixed operation hash.
  const credential = await createSyntheticCredential();
  const userOpHash = toHex32(0xabcdn);
  const synthetic = attachKeyBinding({
    presentation: credential.presentation,
    holderKey: credential.holderKey.privateKey,
    nonce: userOpHash.slice(2),
  });
  const credentials: Credential[] = [];
  const syntheticFile = path.join(workDir, "synthetic.json");
  fs.writeFileSync(
    syntheticFile,
    JSON.stringify(await inputsFor(synthetic, userOpHash, credential.issuerQx, credential.issuerQy)),
  );
  credentials.push({
    name: "synthetic",
    file: syntheticFile,
    signedBytes: (await locateIdentity({ presentation: synthetic })).signingInput.length,
  });

  // A real PID, if one was captured. Its KB-JWT nonce stands in for the
  // operation hash, as in check-real-pid.ts.
  if (fs.existsSync(PRESENTATION_FILE)) {
    const presentation = fs.readFileSync(PRESENTATION_FILE, "utf8").trim();
    const parsed = parseSdJwtVc(presentation);
    const { qx, qy } = issuerKeyFromX5c((parsed.header.x5c as string[])[0]!);
    const realFile = path.join(workDir, "real.json");
    fs.writeFileSync(
      realFile,
      JSON.stringify(
        await inputsFor(presentation, `0x${(await locateKeyBinding(parsed)).nonce}`, qx, qy),
      ),
    );
    credentials.push({ name: "real-pid", file: realFile, signedBytes: parsed.signingInput.length });
  } else {
    say(`No ${PRESENTATION_FILE}; the real-credential runs are skipped.`);
  }

  const configurations: Configuration[] = [
    ...threads.map((count) => ({ credential: credentials[0]!, target: "evm" as const, threads: count })),
    { credential: credentials[0]!, target: "evm-no-zk", threads: threads[0]! },
    ...credentials.slice(1).map((c) => ({ credential: c, target: "evm" as const, threads: threads[0]! })),
    // A first visit: the reference string fetched and decompressed rather
    // than read from IndexedDB. Node keeps it on disk, so only browsers.
    ...(executor.name === "node"
      ? []
      : [{ credential: credentials[0]!, target: "evm" as const, threads: threads[0]!, cold: true }]),
  ];
  const describe = ({ credential: c, target, threads: count, cold }: Configuration) =>
    `${c.name.padEnd(9)} ${target.padEnd(9)} ${String(count).padStart(2)} threads${cold ? " cold" : ""}`;

  const header = [
    "credential",
    "signed_bytes",
    "target",
    "threads",
    "run",
    "init_ms",
    "witness_ms",
    "prove_ms",
    "proof_bytes",
    "max_rss_mb",
    ...executor.columns,
  ];
  const file = path.join(outDir, "prover.csv");
  const keyOf = (credential: string, target: string, threads: string, cold: boolean, run: string) =>
    [credential, target, threads, cold ? "cold" : "", run].join("|");

  const samples = configurations.map((): Measurement[] => []);
  const failures = configurations.map(() => 0);
  const done = new Set<string>();

  // RESUME=1 skips rows a cut-short session already wrote.
  if (RESUME && fs.existsSync(file)) {
    const [first, ...lines] = fs.readFileSync(file, "utf8").trim().split(/\r?\n/);
    if (first !== header.join(",")) {
      throw new Error(`${file} has other columns than this run writes; move it aside to start afresh`);
    }
    for (const line of lines) {
      const row = Object.fromEntries(line.split(",").map((value, i) => [header[i]!, value]));
      const cold = row.cold === "1";
      done.add(keyOf(row.credential!, row.target!, row.threads!, cold, row.run!));
      const index = configurations.findIndex(
        (c) =>
          keyOf(c.credential.name, c.target, String(c.threads), !!c.cold, "") ===
          keyOf(row.credential!, row.target!, row.threads!, cold, ""),
      );
      if (index < 0) continue;
      if (!row.prove_ms) {
        failures[index]!++;
        continue;
      }
      samples[index]!.push({
        initMs: Number(row.init_ms),
        witnessMs: Number(row.witness_ms),
        proveMs: Number(row.prove_ms),
        proofBytes: Number(row.proof_bytes),
        maxRssMb: Number(row.max_rss_mb),
        extra: {},
      });
    }
    say(`Resuming: ${file} already holds ${done.size} measurements.`);
  } else {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(file, `${header.join(",")}\n`);
  }

  say(executor.describe());
  for (let run = 1; run <= RUNS; run++) {
    for (const [index, configuration] of configurations.entries()) {
      const { credential: c, target, threads: count, cold } = configuration;
      if (done.has(keyOf(c.name, target, String(count), !!cold, String(run)))) continue;
      let measured: Measurement | undefined;
      let failure: ProveFailure | undefined;
      try {
        measured = await executor.prove({
          label: `${c.name}, ${target}, ${count} threads${cold ? ", cold" : ""}, run ${run} of ${RUNS}`,
          inputsFile: c.file,
          threads: count,
          target,
          ...(cold ? { cold } : {}),
        });
        samples[index]!.push(measured);
      } catch (error) {
        // A browser that fails a proof is a result; anything else stops the run.
        if (!(error instanceof ProveFailure)) throw error;
        failure = error;
        failures[index]!++;
      }

      const extra = measured?.extra ?? failure?.extra ?? {};
      const row = [
        c.name,
        String(c.signedBytes),
        target,
        String(count),
        String(run),
        ...(measured
          ? [measured.initMs, measured.witnessMs, measured.proveMs, measured.proofBytes, measured.maxRssMb].map(String)
          : ["", "", "", "", ""]),
        ...executor.columns.map((column) => extra[column] ?? ""),
      ];
      fs.appendFileSync(file, `${row.join(",")}\n`);
      say(
        `  run ${run}/${RUNS}  ${describe(configuration)}  ` +
          (measured
            ? `prove ${String(measured.proveMs).padStart(6)} ms`
            : `FAILED, ${failure!.outcome}: ${failure!.message}`),
      );
    }
  }

  say("\nMedians");
  for (const [index, configuration] of configurations.entries()) {
    const taken = samples[index]!;
    const failed = failures[index]! ? `  (${failures[index]} of ${RUNS} failed)` : "";
    if (taken.length === 0) {
      say(`  ${describe(configuration)}  no successful runs${failed}`);
      continue;
    }
    say(
      `  ${describe(configuration)}  ` +
        `prove ${median(taken.map((s) => s.proveMs)).toFixed(0).padStart(6)} ms  ` +
        `witness ${median(taken.map((s) => s.witnessMs)).toFixed(0).padStart(4)} ms  ` +
        `init ${median(taken.map((s) => s.initMs)).toFixed(0).padStart(5)} ms  ` +
        `peak ${Math.max(...taken.map((s) => s.maxRssMb))} MB${failed}`,
    );
  }
  say(`\nWrote ${file}`);
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
