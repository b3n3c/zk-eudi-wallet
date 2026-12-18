import { useCallback, useRef, useState } from "react";

/**
 * The log, kept in `sessionStorage` so it survives the OS evicting the tab while
 * the wallet app is in front, but not the closing of the tab.
 */
const LOG_KEY = "zk-eudi:log";

/** Marks that a run is under way, so a reload during one can be recognised. */
const PENDING_KEY = "zk-eudi:run-in-progress";

function read(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string | null) {
  try {
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, value);
  } catch {
    // Private mode, or storage disabled. The screen still works.
  }
}

/**
 * Why the page started again, in one line: `reload` plus `tab discarded`
 * means the OS evicted the tab; `reload` alone means the renderer died,
 * usually out of memory on a phone; `navigate` means something navigated
 * the page. The elapsed time separates a real page load from a React remount.
 */
export function restartCause(): string {
  const parts: string[] = [];
  try {
    const entry = performance.getEntriesByType("navigation")[0] as
      | PerformanceNavigationTiming
      | undefined;
    if (entry) parts.push(entry.type);
    if ((document as { wasDiscarded?: boolean }).wasDiscarded) {
      parts.push("tab discarded");
    }
    parts.push(`${Math.round(performance.now())}ms into this page`);

    // Non-standard and Chrome-only. The limit is measured in gigabytes on a
    // desktop and in hundreds of megabytes on a phone.
    const memory = (
      performance as {
        memory?: { usedJSHeapSize: number; jsHeapSizeLimit: number };
      }
    ).memory;
    if (memory) {
      const mb = (bytes: number) => Math.round(bytes / 1048576);
      parts.push(
        `heap ${mb(memory.usedJSHeapSize)}/${mb(memory.jsHeapSizeLimit)} MB`,
      );
    }
  } catch {
    // Diagnostics are not worth an exception.
  }
  return parts.join(", ");
}

/** Restores the previous page life's log, and explains a run cut short. */
function initialLines(): string[] {
  const previous = read(LOG_KEY);
  const lines = previous ? previous.split("\n") : [];

  if (read(PENDING_KEY) === "1") {
    write(PENDING_KEY, null);
    lines.push(
      "",
      "The page restarted part-way through, so that run was lost.",
      "Nothing above this line failed — it was interrupted, not rejected.",
      `Why: ${restartCause()}.`,
    );
  }
  return lines;
}

/**
 * Read once per page load, at import. `initialLines` clears the in-progress
 * marker as it reads it, so it must not run inside a `useState` initializer:
 * StrictMode invokes those twice in development.
 */
const INITIAL_LINES = initialLines();

export interface Log {
  lines: string[];
  /** Appends a line. Stable across renders, so effects can depend on it. */
  append: (line: string) => void;
  /** Starts a fresh run: clears the log and raises the in-progress marker. */
  begin: () => void;
  /** Lowers the marker. The log stays on screen until the next run. */
  end: () => void;
}

export function useLog(): Log {
  const [lines, setLines] = useState<string[]>(INITIAL_LINES);

  // A ref carries the current lines into a callback that never changes identity.
  const current = useRef(lines);
  current.current = lines;

  const append = useCallback((line: string) => {
    const next = [...current.current, line];
    current.current = next;
    write(LOG_KEY, next.join("\n"));
    setLines(next);
  }, []);

  const begin = useCallback(() => {
    current.current = [];
    write(LOG_KEY, null);
    write(PENDING_KEY, "1");
    setLines([]);
  }, []);

  const end = useCallback(() => write(PENDING_KEY, null), []);

  return { lines, append, begin, end };
}
