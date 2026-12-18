import type { PidCredential } from "./pidCredential.js";

/**
 * Keeps the last presented credential for this tab, briefly, so an unlock that
 * died during the wallet hand-off can retry without another presentation.
 * Transfers always require a fresh one. Development only: `hold` is a no-op in builds.
 */
const KEY = "zk-eudi:held-credential";

/** Long enough to cover a restart and a retry, short enough to stay current. */
const WINDOW_MS = 5 * 60 * 1000;

interface HeldCredential {
  credential: PidCredential;
  at: number;
}

export function hold(credential: PidCredential): void {
  if (!import.meta.env.DEV) return;
  try {
    const entry: HeldCredential = { credential, at: Date.now() };
    sessionStorage.setItem(KEY, JSON.stringify(entry));
  } catch {
    // Storage disabled. Retrying just costs another presentation.
  }
}

export function held(): PidCredential | undefined {
  if (!import.meta.env.DEV) return undefined;
  try {
    const stored = sessionStorage.getItem(KEY);
    if (!stored) return undefined;

    const entry = JSON.parse(stored) as HeldCredential;
    if (Date.now() - entry.at > WINDOW_MS) {
      release();
      return undefined;
    }
    return entry.credential;
  } catch {
    return undefined;
  }
}

export function release(): void {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // Nothing held, or storage disabled.
  }
}
