/**
 * Messages between frontend/bench.html and the scripts that drive it, through
 * the dev server's broker (frontend/vite-plugins/bench.ts). Imported as types
 * by both, so it must stay free of DOM and Node types.
 */

/** One or more proofs in one page, by one prover. */
export interface ProveJob {
  kind: "prove";
  /** Shown on the device's screen and in the driving script's log. */
  label: string;
  /** The compiled circuit, as nargo writes it. */
  circuit: unknown;
  /** Circuit inputs, as `Noir.execute` takes them. */
  inputs: Record<string, unknown>;
  threads: number;
  target: "evm" | "evm-no-zk";
  /** Reference-string points to load; bb.js's default (2^19) when absent. */
  srsPoints?: number;
  /** Caps the prover's WebAssembly memory, in 64 KiB pages. */
  maxMemoryPages?: number;
  /** Forget the cached reference string first, as a first visit would. */
  cold?: boolean;
  /** Proofs in a row by the same prover: one per page is a fresh measurement. */
  repeat: number;
  /** Send the proof back, for a verifier to check. */
  returnProof?: boolean;
}

/** Stretching a passphrase and committing to it, as opening the wallet does. */
export interface Argon2Job {
  kind: "argon2";
  label: string;
  repeat: number;
  passphrase: string;
  identityValue: string;
  identityJsonLength: number;
}

export type BenchJob = ProveJob | Argon2Job;

/** Where the page ran, as the browser itself reports it. */
export interface BenchEnv {
  userAgent: string;
  mobile?: boolean;
  platform?: string;
  platformVersion?: string;
  model?: string;
  architecture?: string;
  bitness?: string;
  /** Brand and full version, e.g. "Google Chrome 141.0.7390.54". */
  browser?: string;
  secureContext: boolean;
  crossOriginIsolated: boolean;
  /** Whether the W3C Digital Credentials API is there for the wallet to use. */
  digitalCredentials: boolean;
  hardwareConcurrency: number;
  /** navigator.deviceMemory, which the browser rounds and caps. */
  deviceMemoryGb?: number;
  jsHeapLimitMb?: number;
}

export interface ProveInit {
  /** Everything before the first witness, which prove-once.mjs calls init. */
  totalMs: number;
  /** Fetching, inflating and compiling the WebAssembly, and starting its workers. */
  wasmMs: number;
  /** Loading the reference string: from IndexedDB, or fetched and decompressed. */
  srsMs: number;
  srsPoints: number;
  /** Whether IndexedDB already held exactly the points this job needed. */
  srsWarm: boolean;
  /** As bb.js reports them when it starts. */
  threads?: number;
  sharedMemory?: boolean;
  maxMemoryPages?: number;
}

export interface ProveRun {
  witnessMs: number;
  proveMs: number;
  proofBytes: number;
  /** Wall-clock time on the device, to line a run up with a trace. */
  startedAt: number;
  endedAt: number;
  proof?: string;
  publicInputs?: string[];
}

export interface Argon2Outcome {
  argon2Ms: number[];
  /** The first Poseidon2 commitment also starts bb.js's synchronous backend. */
  commitmentFirstMs: number;
  commitmentWarmMs: number;
}

export interface BenchResult {
  ok: boolean;
  error?: string;
  env: BenchEnv;
  init?: ProveInit;
  runs?: ProveRun[];
  argon2?: Argon2Outcome;
  /** How long the page waited to be in front before it started. */
  waitedForVisibleMs: number;
  /** Whether the page was hidden at any point while it measured. */
  hiddenDuringRun: boolean;
  startedAt: number;
  endedAt: number;
  /** bb.js's own log, stamped with page time in ms. */
  log: { t: number; line: string }[];
}

/** What the broker tells a driving script about one job. */
export interface JobStatus {
  state: "queued" | "claimed" | "done";
  /** The last phase the page reported, and how long since it last spoke. */
  phase?: string;
  silentMs?: number;
  result?: BenchResult;
}
