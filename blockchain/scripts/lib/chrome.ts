import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import type { BenchJob, BenchResult } from "./bench-protocol.js";
import { Broker, PAGE_COLUMNS, proveInBrowser, sleep } from "./bench-broker.js";
import {
  cell,
  halving,
  ProveFailure,
  slug,
  type Executor,
  type JobOutcome,
} from "./executors.js";

/**
 * Desktop Chrome on this machine: EXECUTOR=chrome, a control between the Node
 * figures and a phone. Each job is a fresh browser process; the profile
 * persists, so the reference string stays cached as for a returning visitor.
 *
 *   CHROME_PATH            the browser, if it is not in the usual place
 *   CHROME_HEADLESS        1 (default): no window, so Chrome never deprioritises the tab
 *   CHROME_FRESH_PROFILE   1: a new profile, and a new download, per job
 */

const say = (line = "") => fs.writeSync(1, `${line}\n`);

const CANDIDATES = [
  process.env.CHROME_PATH,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, "Google/Chrome/Application/chrome.exe"),
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
];

export async function chromeExecutor(): Promise<Executor> {
  const chrome = CANDIDATES.find((candidate) => candidate && fs.existsSync(candidate));
  if (!chrome) throw new Error("Chrome not found; set CHROME_PATH");

  const headless = process.env.CHROME_HEADLESS !== "0";
  const fresh = process.env.CHROME_FRESH_PROFILE === "1";
  const profile = path.join(os.tmpdir(), "zk-eudi-bench-chrome");
  const broker = new Broker();
  const version = chromeVersion(chrome);
  const cpus = os.cpus();
  // The processor names the machine; a hostname has no place in results.
  const machine = cpus[0]!.model.split(" w/")[0]!.trim();

  async function runJob(job: BenchJob): Promise<JobOutcome> {
    const id = await broker.submit(job);
    const dir = fresh ? fs.mkdtempSync(path.join(os.tmpdir(), "zk-eudi-bench-chrome-")) : profile;
    const extra = { executor: "chrome", device: cell(machine) };
    const browser = spawn(
      chrome!,
      [
        ...(headless ? ["--headless=new"] : ["--window-size=900,900"]),
        `--user-data-dir=${dir}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-component-update",
        broker.pageUrl(id),
      ],
      { stdio: "ignore", detached: process.platform !== "win32" },
    );

    try {
      let result: BenchResult;
      try {
        result = await broker.wait(id, (phase) => say(`      - ${phase}`));
      } catch (error) {
        if (error instanceof ProveFailure) {
          throw new ProveFailure(error.outcome, error.message, extra);
        }
        throw error;
      }
      const peak = rendererPeakMb(browser);
      return {
        result,
        maxRssMb: peak ?? Number.NaN,
        extra: { ...extra, rss_source: peak === undefined ? "unavailable" : "peak working set" },
      };
    } finally {
      stop(browser);
      await broker.remove(id);
      if (fresh) await removeWhenReleased(dir);
    }
  }

  return {
    name: "chrome",
    columns: PAGE_COLUMNS,

    async prepare(base) {
      await broker.ping();
      const outDir = path.resolve(process.env.OUT ?? path.join(base, "chrome", slug(machine)));
      fs.mkdirSync(outDir, { recursive: true });
      const facts: [string, unknown][] = [
        ["measured_at", new Date().toISOString()],
        ["cpu", cpus[0]!.model],
        ["logical_cores", cpus.length],
        ["memory_gib", (os.totalmem() / 2 ** 30).toFixed(1)],
        ["os", `${os.platform()} ${os.release()}`],
        ["chrome", version],
        ["headless", headless ? "yes" : "no"],
        ["profile", fresh ? "new per job: every job a first visit" : "one per session"],
        ["power", powerState()],
        ["peak_rss", "the renderer process's peak working set"],
      ];
      fs.writeFileSync(
        path.join(outDir, "device.csv"),
        ["key,value", ...facts.map(([key, value]) => `${key},${cell(value)}`)].join("\n") + "\n",
      );
      return outDir;
    },

    describe() {
      return (
        `Chrome ${version}${headless ? ", headless" : ""}: ${cpus[0]!.model}, ` +
        `${cpus.length} logical cores, ${(os.totalmem() / 2 ** 30).toFixed(1)} GiB`
      );
    },

    defaultThreads() {
      return halving(cpus.length);
    },

    prove(request) {
      return proveInBrowser(request, runJob);
    },

    runJob,

    async finish() {},
  };
}

/**
 * The power plan, and whether the machine runs on its battery: a laptop's
 * clocks depend on both, and the committed Node figures record neither.
 */
function powerState(): string {
  if (process.platform !== "win32") return "";
  const scheme = spawnSync("powercfg", ["/getactivescheme"], { encoding: "utf8" }).stdout ?? "";
  const status = spawnSync(
    "powershell",
    ["-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_Battery).BatteryStatus"],
    { encoding: "utf8" },
  ).stdout?.trim();
  // Win32_Battery: 1, 4 and 5 are discharging; the rest mean mains power.
  const source = !status ? "no battery" : ["1", "4", "5"].includes(status) ? "on battery" : "on mains";
  return `${/\(([^)]+)\)/.exec(scheme)?.[1] ?? "unknown plan"}, ${source}`;
}

function chromeVersion(chrome: string): string {
  if (process.platform === "win32") {
    const result = spawnSync(
      "powershell",
      ["-NoProfile", "-NonInteractive", "-Command", `(Get-Item '${chrome}').VersionInfo.ProductVersion`],
      { encoding: "utf8" },
    );
    return result.stdout?.trim() || "unknown";
  }
  const result = spawnSync(chrome, ["--version"], { encoding: "utf8" });
  return result.stdout?.trim().replace(/^\D+/, "") || "unknown";
}

/**
 * The largest peak working set among the browser's renderer processes, in
 * MB. The page, its workers and its WebAssembly memory all live in one.
 */
function rendererPeakMb(browser: ChildProcess): number | undefined {
  if (!browser.pid) return undefined;
  if (process.platform === "win32") {
    const script =
      `(Get-CimInstance Win32_Process -Filter "ParentProcessId=${browser.pid}" | ` +
      `Where-Object { $_.CommandLine -like '*--type=renderer*' } | ` +
      `Measure-Object -Property PeakWorkingSetSize -Maximum).Maximum`;
    const result = spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], {
      encoding: "utf8",
    });
    const kb = Number(result.stdout?.trim());
    return kb > 0 ? Math.round(kb / 1024) : undefined;
  }
  if (process.platform === "linux") {
    const children = spawnSync("ps", ["-o", "pid=", "--ppid", String(browser.pid)], { encoding: "utf8" });
    let peak = 0;
    for (const pid of (children.stdout ?? "").split(/\s+/).filter(Boolean)) {
      try {
        if (!fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").includes("--type=renderer")) continue;
        const hwm = /VmHWM:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${pid}/status`, "utf8"));
        if (hwm) peak = Math.max(peak, Number(hwm[1]));
      } catch {
        // Gone already.
      }
    }
    return peak > 0 ? Math.round(peak / 1024) : undefined;
  }
  return undefined;
}

function stop(browser: ChildProcess) {
  if (!browser.pid) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/PID", String(browser.pid), "/T", "/F"], { stdio: "ignore" });
  } else {
    try {
      process.kill(-browser.pid, "SIGKILL");
    } catch {
      // Already gone.
    }
  }
}

/** Chrome's children let go of the profile a moment after it is killed. */
async function removeWhenReleased(dir: string) {
  for (let attempt = 0; attempt < 10; attempt++) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      await sleep(500);
    }
  }
}
