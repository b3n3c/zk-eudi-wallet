import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import {
  computeIdentityCommitment,
  passphraseToField,
} from "@zk-eudi/proof-inputs";

import type {
  Argon2Job,
  Argon2Outcome,
  BenchEnv,
  BenchJob,
  BenchResult,
  ProveInit,
  ProveJob,
  ProveRun,
} from "../../../blockchain/scripts/lib/bench-protocol.js";

/**
 * The page end of the benchmark harness (blockchain/scripts/lib/executors.ts):
 * claims one job from the dev server, runs it with the wallet's bb.js, Noir and
 * memory settings, and posts back timings. With no job it only describes the browser.
 */

/** bb.js's reference string outside iOS, and what one point costs cached. */
const DEFAULT_SRS_POINTS = 2 ** 19;
const SRS_POINT_BYTES = 64;

/** Where bb.js caches the reference string: idb-keyval's default store. */
const SRS_DB = "keyval-store";
const SRS_STORE = "keyval";

/** What bb.js logs as it starts, which says what it did with the options. */
const STARTED = /threads: (\d+); shared memory: (true|false)/;
const MAXIMUM = /max memory: (\d+) pages/;

const output = document.querySelector("#out");
const shown: string[] = [];

/**
 * Provers are never destroyed: the driving script reads the renderer's peak
 * memory after the page reports, and then ends the browser itself.
 */
const retained: unknown[] = [];

const now = () => performance.now();
const ms = (value: number) => Math.round(value);

function show(line = "") {
  shown.push(line);
  if (output) output.textContent = shown.join("\n");
}

export async function start() {
  try {
    const env = await describeEnvironment();
    for (const line of summarise(env)) show(line);

    const id = new URLSearchParams(location.search).get("job");
    if (!id) {
      show();
      show("No job to run. The bench scripts open this page with ?job=<id>.");
      return;
    }

    // Chrome restores its tabs after a force-stop. A restored bench tab finds
    // its job taken and does nothing, rather than proving beside the next one.
    const job = await claim(id);
    if (!job) {
      show();
      show(`Job ${id} is not waiting for a page; nothing to do.`);
      return;
    }

    show();
    show(job.label);
    const result = await execute(id, job, env);
    await report(id, result);
    show(result.ok ? "Done." : `Failed: ${result.error}`);
  } catch (error) {
    show(`Could not run: ${describeError(error)}`);
  }
}

async function execute(
  id: string,
  job: BenchJob,
  env: BenchEnv,
): Promise<BenchResult> {
  const log: BenchResult["log"] = [];
  const phase = (name: string) => {
    show(`  ${name}`);
    void tell(id, "progress", { phase: name }).catch(() => {});
  };

  const waitedForVisibleMs = await inFront();
  let hiddenDuringRun = false;
  const onVisibility = () => {
    if (document.visibilityState !== "visible") hiddenDuringRun = true;
  };
  document.addEventListener("visibilitychange", onVisibility);

  // Silence is how the driving script tells a killed page from a slow one.
  const heartbeat = setInterval(
    () => void tell(id, "progress", {}).catch(() => {}),
    5_000,
  );
  const lock = await keepScreenOn();

  const startedAt = Date.now();
  const common = () => ({
    env,
    waitedForVisibleMs,
    hiddenDuringRun,
    startedAt,
    endedAt: Date.now(),
    log,
  });
  try {
    const outcome =
      job.kind === "prove"
        ? await prove(job, phase, log)
        : await argon2(job, phase);
    return { ok: true, ...common(), ...outcome };
  } catch (error) {
    return { ok: false, error: describeError(error), ...common() };
  } finally {
    clearInterval(heartbeat);
    document.removeEventListener("visibilitychange", onVisibility);
    void lock?.release().catch(() => {});
  }
}

async function prove(
  job: ProveJob,
  phase: (name: string) => void,
  log: BenchResult["log"],
): Promise<{ init: ProveInit; runs: ProveRun[] }> {
  const circuit = job.circuit as CompiledCircuit;
  const points = job.srsPoints ?? DEFAULT_SRS_POINTS;

  // A cache holding more points than this job needs is no warm start for it:
  // bb.js hands the prover every point it has cached, and the extra copy
  // would show up as memory this circuit never asked for.
  let cached = await cachedSrsBytes();
  if (job.cold || cached > points * SRS_POINT_BYTES) {
    phase(
      job.cold
        ? "forgetting the cached reference string"
        : "dropping a cached reference string larger than this job needs",
    );
    await forgetSrs();
    cached = 0;
  }

  const logger = (line: string) => {
    if (log.length < 500) log.push({ t: ms(now()), line });
  };

  phase(`starting the prover, ${job.threads} threads`);
  const t0 = now();
  const api = await Barretenberg.new({
    threads: job.threads,
    logger,
    skipSrsInit: true,
    ...(job.maxMemoryPages ? { memory: { maximum: job.maxMemoryPages } } : {}),
  });
  retained.push(api);
  const t1 = now();

  phase("loading the reference string");
  await api.initSRSChonk(job.srsPoints);
  const t2 = now();
  const backend = new UltraHonkBackend(circuit.bytecode, api);
  const noir = new Noir(circuit);
  const t3 = now();

  const started = firstMatch(log, STARTED);
  const maximum = firstMatch(log, MAXIMUM);
  const init: ProveInit = {
    totalMs: ms(t3 - t0),
    wasmMs: ms(t1 - t0),
    srsMs: ms(t2 - t1),
    srsPoints: points,
    srsWarm: cached >= points * SRS_POINT_BYTES,
    ...(started
      ? { threads: Number(started[1]), sharedMemory: started[2] === "true" }
      : {}),
    ...(maximum ? { maxMemoryPages: Number(maximum[1]) } : {}),
  };

  const runs: ProveRun[] = [];
  for (let index = 1; index <= job.repeat; index++) {
    const of = job.repeat > 1 ? ` ${index}/${job.repeat}` : "";
    phase(`witness${of}`);
    const startedAt = Date.now();
    const w0 = now();
    const { witness } = await noir.execute(job.inputs as never);
    const w1 = now();

    phase(`proving${of}`);
    const { proof, publicInputs } = await backend.generateProof(witness, {
      verifierTarget: job.target,
    });
    const p1 = now();

    runs.push({
      witnessMs: ms(w1 - w0),
      proveMs: ms(p1 - w1),
      proofBytes: proof.length,
      startedAt,
      endedAt: Date.now(),
      ...(job.returnProof ? { proof: toHex(proof), publicInputs } : {}),
    });
    show(`    witness ${ms(w1 - w0)} ms, proof ${ms(p1 - w1)} ms`);
  }
  return { init, runs };
}

async function argon2(
  job: Argon2Job,
  phase: (name: string) => void,
): Promise<{ argon2: Argon2Outcome }> {
  const argon2Ms: number[] = [];
  let stretched = "";
  for (let index = 1; index <= job.repeat; index++) {
    phase(`Argon2id ${index}/${job.repeat}`);
    const t0 = now();
    stretched = await passphraseToField(job.passphrase, job.identityValue);
    argon2Ms.push(ms(now() - t0));
    show(`    ${argon2Ms.at(-1)} ms`);
  }

  // The first call also starts bb.js's synchronous backend on this thread.
  phase("Poseidon2 commitment");
  const commit = () =>
    computeIdentityCommitment({
      identityValue: job.identityValue,
      identityJsonLength: job.identityJsonLength,
      passphrase: stretched,
    });
  const c0 = now();
  await commit();
  const c1 = now();
  await commit();
  const c2 = now();

  return {
    argon2: {
      argon2Ms,
      commitmentFirstMs: ms(c1 - c0),
      commitmentWarmMs: ms(c2 - c1),
    },
  };
}

interface UserAgentData {
  mobile?: boolean;
  platform?: string;
  getHighEntropyValues?(hints: string[]): Promise<{
    model?: string;
    platformVersion?: string;
    architecture?: string;
    bitness?: string;
    fullVersionList?: { brand: string; version: string }[];
  }>;
}

async function describeEnvironment(): Promise<BenchEnv> {
  const data = (navigator as { userAgentData?: UserAgentData }).userAgentData;
  const high = await data
    ?.getHighEntropyValues?.([
      "model",
      "platformVersion",
      "architecture",
      "bitness",
      "fullVersionList",
    ])
    .catch(() => undefined);

  const brands = high?.fullVersionList ?? [];
  const brand =
    brands.find((entry) => entry.brand === "Google Chrome") ??
    brands.find((entry) => !/not.?a.?brand/i.test(entry.brand));

  // Both non-standard; Chrome has them.
  const memory = (performance as { memory?: { jsHeapSizeLimit: number } })
    .memory;
  const deviceMemory = (navigator as { deviceMemory?: number }).deviceMemory;

  return {
    userAgent: navigator.userAgent,
    mobile: data?.mobile,
    platform: data?.platform,
    platformVersion: high?.platformVersion || undefined,
    model: high?.model || undefined,
    architecture: high?.architecture || undefined,
    bitness: high?.bitness || undefined,
    browser: brand ? `${brand.brand} ${brand.version}` : undefined,
    secureContext: window.isSecureContext,
    crossOriginIsolated: window.crossOriginIsolated,
    digitalCredentials:
      typeof (globalThis as Record<string, unknown>).DigitalCredential !==
      "undefined",
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemoryGb: deviceMemory,
    jsHeapLimitMb: memory
      ? Math.round(memory.jsHeapSizeLimit / 2 ** 20)
      : undefined,
  };
}

function summarise(env: BenchEnv): string[] {
  const yes = (flag: boolean) => (flag ? "yes" : "NO ");
  const device = [
    env.platform,
    env.platformVersion,
    env.model,
    env.bitness ? `${env.bitness}-bit` : undefined,
  ].filter(Boolean);
  return [
    `Browser        ${env.browser ?? env.userAgent}`,
    `Device         ${device.join(", ") || "unknown"}`,
    `Cores          ${env.hardwareConcurrency}`,
    `Memory         ${env.deviceMemoryGb ?? "?"} GB as the browser rounds it, ` +
      `JS heap limit ${env.jsHeapLimitMb ?? "?"} MB`,
    `Secure context ${yes(env.secureContext)}  crypto.subtle, and the wallet`,
    `Isolated       ${yes(env.crossOriginIsolated)}  threads; without it bb.js proves on one`,
    `DC API         ${yes(env.digitalCredentials)}  reaching the EUDI wallet`,
  ];
}

async function claim(id: string): Promise<BenchJob | undefined> {
  const response = await fetch(`/__bench/jobs/${id}/claim`, { method: "POST" });
  // Taken, or from a dev server that has since restarted.
  if (response.status === 409 || response.status === 404) return undefined;
  if (!response.ok) {
    throw new Error(`claiming job ${id}: ${response.status} ${await response.text()}`);
  }
  return (await response.json()) as BenchJob;
}

async function tell(id: string, what: "progress" | "result", body: unknown) {
  const response = await fetch(`/__bench/jobs/${id}/${what}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${what}: ${response.status}`);
}

/** Retries posting the result: a USB reset drops `adb reverse` until the driving script restores it. */
async function report(id: string, result: BenchResult) {
  for (let attempt = 1; ; attempt++) {
    try {
      await tell(id, "result", result);
      return;
    } catch (error) {
      if (attempt === 60) throw error;
      if (attempt === 1) show("  cannot reach the dev server; retrying for five minutes");
      await new Promise((resolve) => setTimeout(resolve, 5_000));
    }
  }
}

/** Resolves once the page is in front, with how long that took. */
function inFront(): Promise<number> {
  if (document.visibilityState === "visible") return Promise.resolve(0);
  show("  waiting to be in front: is the screen on and unlocked?");
  const t0 = now();
  return new Promise((resolve) => {
    const check = () => {
      if (document.visibilityState !== "visible") return;
      document.removeEventListener("visibilitychange", check);
      resolve(ms(now() - t0));
    };
    document.addEventListener("visibilitychange", check);
  });
}

/** Best effort: the driving script keeps the screen on as well. */
async function keepScreenOn(): Promise<WakeLockSentinel | undefined> {
  try {
    return await navigator.wakeLock?.request("screen");
  } catch {
    return undefined;
  }
}

async function cachedSrsBytes(): Promise<number> {
  // Opening a database that does not exist creates it, without the store
  // idb-keyval expects, and bb.js could never cache into it. So look first.
  const known = await indexedDB.databases().catch(() => []);
  if (!known.some((database) => database.name === SRS_DB)) return 0;

  const database = await settle(indexedDB.open(SRS_DB));
  try {
    if (!database.objectStoreNames.contains(SRS_STORE)) return 0;
    const points = await settle(
      database.transaction(SRS_STORE).objectStore(SRS_STORE).get("g1Data"),
    );
    return (points as { byteLength?: number } | undefined)?.byteLength ?? 0;
  } finally {
    database.close();
  }
}

function forgetSrs(): Promise<void> {
  return new Promise((resolve) => {
    const request = indexedDB.deleteDatabase(SRS_DB);
    request.onsuccess = () => resolve();
    request.onerror = () => resolve();
    request.onblocked = () => resolve();
  });
}

function settle<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function firstMatch(log: BenchResult["log"], pattern: RegExp) {
  for (const { line } of log) {
    const match = pattern.exec(line);
    if (match) return match;
  }
  return undefined;
}

function toHex(bytes: Uint8Array): string {
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

function describeError(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}
