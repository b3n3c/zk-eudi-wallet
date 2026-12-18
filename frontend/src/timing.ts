/**
 * Times each step of the real flow for the device benchmark and posts it to a
 * dev-only endpoint (benchmark/results/e2e.csv); builds record nothing. Kept in
 * sessionStorage, so a run the phone kills is reported as "interrupted" on the
 * next page load. Steps nest, so each records its start time and duration.
 */

const KEY = "zk-eudi:timings";

interface Step {
  step: string;
  offsetMs: number;
  durationMs: number;
}

interface TimedRun {
  run: string;
  flow: string;
  startedAt: number;
  /** When this page loaded: runs that share it happened in the same tab. */
  page: number;
  steps: Step[];
}

let current: TimedRun | undefined;

/** Starts timing one action of the holder's: opening the wallet, a transfer. */
export function beginTimedRun(flow: string): void {
  if (!import.meta.env.DEV) return;
  current = {
    run: crypto.randomUUID().slice(0, 8),
    flow,
    startedAt: Date.now(),
    page: Math.round(performance.timeOrigin),
    steps: [],
  };
  save(current);
}

/** Times one step of the run in progress; outside a run it only does the work. */
export async function timed<T>(step: string, work: () => Promise<T>): Promise<T> {
  const run = current;
  if (!run) return work();
  const offsetMs = Date.now() - run.startedAt;
  const started = performance.now();
  try {
    return await work();
  } finally {
    run.steps.push({ step, offsetMs, durationMs: Math.round(performance.now() - started) });
    if (run === current) save(run);
  }
}

/** Ends the run in progress, and reports it. `error` says it failed. */
export function endTimedRun(error?: string): void {
  const run = current;
  if (!run) return;
  current = undefined;
  forget();
  void report(run, error === undefined ? "ok" : "failed", error, Date.now());
}

/** Reports a run the page did not live to finish. Call once, as the page loads. */
export function reportInterruptedRun(cause: string): void {
  if (!import.meta.env.DEV) return;
  const run = load();
  if (!run) return;
  forget();
  void report(run, "interrupted", cause);
}

async function report(run: TimedRun, outcome: string, note?: string, endedAt?: number) {
  try {
    await fetch("/__dev/timings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...run, outcome, note, endedAt, ...(await environment()) }),
    });
  } catch {
    // No dev server to tell. Not worth troubling the holder over.
  }
}

/** Which device and browser, as the browser reports them. */
export async function environment(): Promise<{ device?: string; browser?: string }> {
  const data = (
    navigator as {
      userAgentData?: {
        platform?: string;
        getHighEntropyValues?(hints: string[]): Promise<{
          model?: string;
          fullVersionList?: { brand: string; version: string }[];
        }>;
      };
    }
  ).userAgentData;
  const high = await data?.getHighEntropyValues?.(["model", "fullVersionList"]).catch(() => undefined);
  const brand = high?.fullVersionList?.find((entry) => entry.brand === "Google Chrome");
  return {
    device: high?.model || data?.platform || undefined,
    browser: brand ? `${brand.brand} ${brand.version}` : undefined,
  };
}

function save(run: TimedRun) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(run));
  } catch {
    // Storage disabled: an interrupted run goes unreported, nothing more.
  }
}

function load(): TimedRun | undefined {
  try {
    const stored = sessionStorage.getItem(KEY);
    return stored ? (JSON.parse(stored) as TimedRun) : undefined;
  } catch {
    return undefined;
  }
}

function forget() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // Nothing stored, or storage disabled.
  }
}
