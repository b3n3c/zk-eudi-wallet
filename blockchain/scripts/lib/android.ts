import { spawnSync } from "node:child_process";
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
 * Chrome on an Android phone, driven over adb: EXECUTOR=android.
 *
 * Each job gets a freshly started Chrome; afterwards the renderer's peak memory
 * (VmHWM) is read, a Perfetto trace is pulled, and the bench tabs are closed.
 * A page that goes silent is looked up in logcat for low-memory kills.
 *
 * Between jobs the phone cools back near its resting skin temperature: thermal
 * status alone recovers too early, and a warm phone throttles sooner.
 *
 *   ANDROID_SERIAL     which device, when adb sees more than one
 *   CHROME_PACKAGE     com.android.chrome; com.chrome.beta as a control
 *   TRACE              light (default): memory, CPU frequency and battery;
 *                      full: scheduling as well; off
 *   MIN_PAUSE_S        the shortest pause between jobs (30)
 *   IDLE_TEMP_C        the resting temperature to cool back to (default: the
 *                      skin's, or the battery's, when the session starts)
 *   COOLDOWN_DELTA_C   how far above it a job may start (1.5)
 *   COOLDOWN_MAX_S     the longest a job waits to cool (900); 0 disables the wait
 */

const ANDROID_COLUMNS = [
  "temp_start_c",
  "temp_end_c",
  "skin_start_c",
  "skin_end_c",
  "cpu_start_c",
  "cpu_end_c",
  "thermal_start",
  "thermal_end",
  "battery_pct",
  "plugged",
  "cooldown_s",
  "usb_resets",
  "trace",
];

const ADB = process.env.ADB ?? "adb";
const TRACE_CONFIG = "/data/local/tmp/zk-bench.pbtx";
const TRACE_DIR = "/data/misc/perfetto-traces";

const say = (line = "") => fs.writeSync(1, `${line}\n`);

interface Battery {
  tempC: number;
  level: number;
  /** usb, ac, wireless, or battery when nothing is. */
  plugged: string;
}

interface Thermal {
  /** Android's thermal status: 0 none, 1 light, 2 moderate, 3 severe and up. */
  status?: number;
  skinC?: number;
  cpuC?: number;
}

interface Ran {
  status: number | null;
  stdout: string;
  stderr: string;
}

function adb(serial: string | undefined, args: string[]): Ran {
  const result = spawnSync(ADB, serial ? ["-s", serial, ...args] : args, {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (result.error) {
    throw new Error(
      `could not run adb (${result.error.message}): install Android platform-tools, or set ADB`,
    );
  }
  return { status: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

export async function androidExecutor(): Promise<Executor> {
  const serial = pickDevice();
  const pkg = process.env.CHROME_PACKAGE ?? "com.android.chrome";
  const broker = new Broker();
  const mode = process.env.TRACE ?? "light";
  if (!["off", "light", "full"].includes(mode)) throw new Error(`TRACE=${mode}: expected off, light or full`);
  let tracing = mode !== "off";

  const minPauseS = Number(process.env.MIN_PAUSE_S ?? 30);
  const delta = Number(process.env.COOLDOWN_DELTA_C ?? 1.5);
  const maxWaitS = Number(process.env.COOLDOWN_MAX_S ?? 900);
  /** What the cool-down watches, and the reading it waits for; set by prepare(). */
  let gauge: "skin" | "battery" = "skin";
  let idle = Number.NaN;

  const run = (args: string[]) => adb(serial, args);
  const must = (args: string[]) => {
    const result = run(args);
    if (result.status !== 0) {
      throw new Error(`adb ${args.join(" ")}: ${(result.stderr || result.stdout).trim()}`);
    }
    return result.stdout;
  };
  const shell = (command: string) => run(["shell", command]).stdout;

  const facts = readFacts();
  let outDir = "";
  let lastEnded = 0;
  /** Times `adb reverse` had to be restored during the current job. */
  let resets = 0;
  let undo: (() => void)[] = [];
  /** This machine's port for Chrome's DevTools socket, once found; null if it cannot be. */
  let devtools: number | null | undefined;

  function readFacts() {
    const prop = (name: string) => shell(`getprop ${name}`).trim();
    const brand = prop("ro.product.brand");
    const model = prop("ro.product.model");
    const chrome = /versionName=(\S+)/.exec(shell(`dumpsys package ${pkg}`))?.[1];
    if (!chrome) throw new Error(`${pkg} is not installed on the phone (CHROME_PACKAGE)`);
    return {
      brand,
      model,
      name:
        [
          "ro.product.marketname",
          "ro.vendor.oplus.market.name",
          "ro.config.marketing_name",
          "ro.product.vendor.marketname",
        ]
          .map(prop)
          .find(Boolean) ?? `${brand} ${model}`,
      soc: prop("ro.soc.model") || prop("ro.board.platform"),
      android: prop("ro.build.version.release"),
      sdk: prop("ro.build.version.sdk"),
      build: prop("ro.build.display.id"),
      patch: prop("ro.build.version.security_patch"),
      abi: prop("ro.product.cpu.abi"),
      memTotalMb: Math.round((parseKb(shell("cat /proc/meminfo"), "MemTotal") ?? 0) / 1024),
      coreMaxKhz: parseCoreMaxKhz(
        shell(
          "for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/cpuinfo_max_freq; do echo $f $(cat $f); done",
        ),
      ),
      chrome,
    };
  }

  const battery = () => parseBattery(shell("dumpsys battery"));
  const thermal = () => parseThermal(shell("dumpsys thermalservice"));
  const locked = () =>
    /mKeyguardShowing=true/.test(shell("dumpsys activity activities")) ||
    /mDreamingLockscreen=true/.test(shell("dumpsys window"));

  /** The page only runs in front: wake the screen, and wait out a lock screen. */
  async function ensureAwake() {
    if (!/mWakefulness=Awake/.test(shell("dumpsys power"))) {
      run(["shell", "input keyevent KEYCODE_WAKEUP"]);
    }
    if (!locked()) return;
    say("  The phone is locked: unlock it to carry on.");
    for (let waited = 0; locked(); waited += 2) {
      if (waited >= 600) throw new Error("The phone stayed locked for ten minutes.");
      await sleep(2000);
    }
  }

  /** The gauge's reading now, and Android's thermal status. */
  function warmth() {
    const now = thermal();
    return {
      reading: gauge === "skin" ? now.skinC : battery().tempC,
      status: now.status ?? 0,
    };
  }

  /**
   * A pause after the last job, then until the phone is back near its resting
   * temperature and Android reports no thermal mitigation.
   */
  async function coolDown() {
    const started = Date.now();
    const since = lastEnded ? started - lastEnded : Infinity;
    if (since < minPauseS * 1000) await sleep(minPauseS * 1000 - since);

    const ceiling = idle + delta;
    let now = warmth();
    const tooWarm = () => now.status > 0 || (now.reading ?? 0) > ceiling;
    if (maxWaitS > 0 && tooWarm()) {
      say(
        `      - cooling: ${gauge} ${now.reading?.toFixed(1)} C, thermal status ${now.status}; ` +
          `starting at ${ceiling.toFixed(1)} C and status 0`,
      );
      const deadline = started + maxWaitS * 1000;
      const readings: number[] = [];
      let settled = false;
      while (tooWarm() && Date.now() < deadline) {
        await sleep(15_000);
        now = warmth();
        if (now.reading !== undefined) readings.push(now.reading);
        // No cooler than a minute ago is as cool as it gets for now: a
        // resting temperature taken with the screen off may be out of reach.
        if (now.status === 0 && readings.length >= 5 && readings.at(-5)! - readings.at(-1)! < 0.2) {
          settled = true;
          break;
        }
      }
      if (settled && tooWarm()) {
        say(`      - settled at ${now.reading?.toFixed(1)} C, above the ${ceiling.toFixed(1)} C it waited for; starting`);
      } else if (tooWarm()) {
        say(`      - still ${now.reading?.toFixed(1)} C, status ${now.status}, after ${maxWaitS} s; starting anyway`);
      }
    }
    return { state: battery(), waitedS: Math.round((Date.now() - started) / 1000) };
  }

  /** Starts a Perfetto session for one job; tracing is dropped if it will not start. */
  function startTrace(name: string): boolean {
    if (!tracing) return false;
    const started = run([
      "shell",
      `cat ${TRACE_CONFIG} | perfetto --txt -c - -o ${TRACE_DIR}/zk-bench-${name}.pftrace --background`,
    ]);
    if (started.status === 0) return true;
    say(`  Perfetto would not start, so this session has no traces: ${(started.stderr || started.stdout).trim()}`);
    tracing = false;
    return false;
  }

  /** Stops the job's Perfetto session, and pulls its trace into traces/. */
  async function stopTrace(name: string): Promise<string> {
    const remote = `${TRACE_DIR}/zk-bench-${name}.pftrace`;
    const session = () =>
      shell("ps -A -o PID,ARGS")
        .split(/\r?\n/)
        .find((line) => line.includes(remote) && line.includes("perfetto"));
    // Found by its output file; failing that, every perfetto client there is,
    // rather than leave one tracing on the phone for an hour.
    const pids = /^\s*(\d+)/.exec(session() ?? "")?.[1] ?? shell("pidof perfetto").trim();
    if (pids) shell(`kill -INT ${pids}`);
    for (let waited = 0; session() && waited < 30; waited++) await sleep(500);

    const local = path.join(outDir, "traces", `${name}.pftrace`);
    fs.mkdirSync(path.dirname(local), { recursive: true });
    const pulled = run(["pull", remote, local]);
    shell(`rm -f ${remote}`);
    if (pulled.status !== 0) {
      say(`      - could not pull the trace: ${(pulled.stderr || pulled.stdout).trim()}`);
      return "";
    }
    return path.relative(outDir, local).replace(/\\/g, "/");
  }

  /**
   * Forwards Chrome's DevTools socket to this machine, the first time a job
   * needs it. Chrome stable calls it chrome_devtools_remote; its other
   * channels prefix their package name.
   */
  async function devtoolsPort(): Promise<number | null> {
    if (devtools !== undefined) return devtools;
    for (const socket of [`${pkg}_devtools_remote`, "chrome_devtools_remote"]) {
      const forwarded = run(["forward", "tcp:0", `localabstract:${socket}`]);
      const port = Number(forwarded.stdout.trim());
      if (forwarded.status !== 0 || !port) continue;
      try {
        const version = await fetch(`http://127.0.0.1:${port}/json/version`, {
          signal: AbortSignal.timeout(3000),
        });
        const owner = ((await version.json()) as { "Android-Package"?: string })["Android-Package"];
        if (version.ok && (owner === undefined || owner === pkg)) {
          undo.push(() => run(["forward", "--remove", `tcp:${port}`]));
          return (devtools = port);
        }
      } catch {
        // Nothing listening under that name.
      }
      run(["forward", "--remove", `tcp:${port}`]);
    }
    say("  Could not reach Chrome's DevTools socket, so bench tabs will pile up in Chrome.");
    return (devtools = null);
  }

  /**
   * Closes every bench tab. Chrome restores its tabs when it starts again,
   * and a restored bench page would load beside the next job's.
   */
  async function closeBenchTabs() {
    const port = await devtoolsPort();
    if (!port) return;
    try {
      const listed = await fetch(`http://127.0.0.1:${port}/json/list`, {
        signal: AbortSignal.timeout(5000),
      });
      const targets = (await listed.json()) as { id: string; type: string; url: string }[];
      for (const target of targets) {
        if (target.type !== "page" || !target.url.includes("/bench.html")) continue;
        await fetch(`http://127.0.0.1:${port}/json/close/${target.id}`, {
          signal: AbortSignal.timeout(5000),
        });
      }
    } catch (error) {
      say(`      - could not close the bench tabs: ${error instanceof Error ? error.message : error}`);
    }
  }

  /**
   * The largest peak among Chrome's renderers. The page, its workers and its
   * WebAssembly memory all live in one, so this is the prover's footprint as
   * Android sees it.
   */
  function rendererPeak(): { mb: number; source: string } {
    const all = parseProcesses(shell("ps -A -o PID,NAME"), pkg);
    const renderers = all.filter(({ name }) => name.includes(":sandboxed_process"));
    let best = { kb: 0, source: "unreadable" };
    for (const { pid } of renderers.length > 0 ? renderers : all) {
      const hwm = parseKb(shell(`cat /proc/${pid}/status`), "VmHWM");
      if (hwm !== undefined) {
        if (hwm > best.kb) best = { kb: hwm, source: "VmHWM" };
        continue;
      }
      const rss = parseMeminfoRssKb(shell(`dumpsys meminfo ${pid}`));
      if (rss !== undefined && rss > best.kb) best = { kb: rss, source: "dumpsys RSS, not a peak" };
    }
    return { mb: Math.round(best.kb / 1024), source: best.source };
  }

  /** What logcat recorded about Chrome dying since `since`, kept in logs/. */
  function explain(since: string, name: string): { outcome?: string; detail: string } {
    // Through the shell, not `adb logcat`, which quotes its arguments itself.
    const log = shell(`logcat -d -v time -T '${since}' -b main,system,events,crash`);
    const { lines, outcome } = chromeDeaths(log, pkg);
    if (lines.length === 0) return { detail: "" };

    const file = path.join(outDir, "logs", `${name}.log`);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, lines.join("\n") + "\n");
    return {
      ...(outcome ? { outcome } : {}),
      detail: `\n        logcat, kept in logs/${name}.log: ${lines.at(-1)?.trim()}`,
    };
  }

  /** Restores `adb reverse` if a USB reset dropped it, counting restores for the job's row. */
  function keepReverse() {
    const listed = run(["reverse", "--list"]);
    // The device is not back yet; the next call will see.
    if (listed.status !== 0 || listed.stdout.includes(`tcp:${broker.port} `)) return;
    if (run(["reverse", `tcp:${broker.port}`, `tcp:${broker.port}`]).status === 0) {
      resets++;
      say("      - the USB connection reset; adb reverse restored");
    }
  }

  async function runJob(job: BenchJob): Promise<JobOutcome> {
    const id = await broker.submit(job);
    const name = `${slug(job.label)}-${id}`;
    let traced = false;
    resets = 0;
    try {
      const { state, waitedS } = await coolDown();
      await ensureAwake();
      keepReverse();
      const warm = thermal();
      const extra: Record<string, string> = {
        executor: "android",
        device: cell(facts.name),
        temp_start_c: state.tempC.toFixed(1),
        skin_start_c: warm.skinC?.toFixed(1) ?? "",
        cpu_start_c: warm.cpuC?.toFixed(1) ?? "",
        thermal_start: cell(warm.status),
        battery_pct: cell(state.level),
        plugged: state.plugged,
        cooldown_s: String(waitedS),
      };

      // A fresh browser for every job, as a fresh process for every Node run.
      must(["shell", `am force-stop ${pkg}`]);
      await sleep(1000);
      traced = startTrace(name);
      // Logcat is read from here on, after the force-stop's own kills.
      const since = shell("date '+%m-%d %H:%M:%S.000'").trim();
      const opened = must([
        "shell",
        `am start -a android.intent.action.VIEW -d '${broker.pageUrl(id)}' ${pkg}`,
      ]);
      if (/Error|Exception/.test(opened)) {
        throw new Error(`Chrome would not open the page: ${opened.trim()}`);
      }

      let result: BenchResult | undefined;
      let failure: ProveFailure | undefined;
      let ticks = 0;
      try {
        result = await broker.wait(
          id,
          (phase) => say(`      - ${phase}`),
          () => {
            if (++ticks % 5 === 0) keepReverse();
          },
        );
      } catch (error) {
        if (!(error instanceof ProveFailure)) throw error;
        failure = error;
      }

      // Read while the page is still alive: the peak is the renderer's own.
      const peak = result ? rendererPeak() : undefined;
      // And before its tab is closed, which ends the renderer too.
      const cause = failure || !result ? explain(since, name) : undefined;
      const cooled = battery();
      const hot = thermal();
      const trace = traced ? await stopTrace(name) : "";
      traced = false;
      await closeBenchTabs();
      const end = {
        temp_end_c: cooled.tempC.toFixed(1),
        skin_end_c: hot.skinC?.toFixed(1) ?? "",
        cpu_end_c: hot.cpuC?.toFixed(1) ?? "",
        thermal_end: cell(hot.status),
        usb_resets: String(resets),
        trace,
      };

      if (failure || !result || !peak) {
        // Silence after the USB connection reset is the connection, not the page.
        const outcome =
          cause?.outcome ??
          (failure?.outcome === "silent" && resets > 0 ? "disconnected" : failure?.outcome ?? "error");
        throw new ProveFailure(
          outcome,
          `${failure?.message ?? "no result"}` +
            (resets > 0 ? ` (the USB connection reset ${resets} time(s))` : "") +
            (cause?.detail ?? ""),
          { ...extra, ...end },
        );
      }
      return { result, maxRssMb: peak.mb, extra: { ...extra, ...end, rss_source: peak.source } };
    } finally {
      if (traced) await stopTrace(name);
      lastEnded = Date.now();
      await broker.remove(id);
    }
  }

  async function finish() {
    for (const step of undo.reverse()) {
      try {
        step();
      } catch {
        // Best effort: the phone may be gone.
      }
    }
    undo = [];
  }

  return {
    name: "android",
    columns: [...PAGE_COLUMNS, ...ANDROID_COLUMNS],

    async prepare(base) {
      await broker.ping();
      outDir = path.resolve(
        process.env.OUT ?? path.join(base, "android", slug(`${facts.brand} ${facts.model}`)),
      );
      fs.mkdirSync(outDir, { recursive: true });
      process.once("SIGINT", () => void finish().finally(() => process.exit(130)));

      // The page is served by this machine, and the phone reaches it as its own localhost.
      const port = broker.port;
      if (!run(["reverse", "--list"]).stdout.includes(`tcp:${port} `)) {
        must(["reverse", `tcp:${port}`, `tcp:${port}`]);
        undo.push(() => run(["reverse", "--remove", `tcp:${port}`]));
      }

      // Keep the screen on between jobs. Some vendor ROMs refuse this over adb;
      // "Stay awake" in developer options does the same.
      const stayOn = shell("settings get global stay_on_while_plugged_in").trim() || "0";
      if (stayOn === "0" || battery().plugged === "battery") {
        const timeout = shell("settings get system screen_off_timeout").trim() || "30000";
        const kept =
          run(["shell", "svc power stayon true"]).status === 0 &&
          run(["shell", "settings put system screen_off_timeout 1800000"]).status === 0;
        undo.push(() => {
          run(["shell", `settings put global stay_on_while_plugged_in ${stayOn}`]);
          run(["shell", `settings put system screen_off_timeout ${timeout}`]);
        });
        if (!kept) {
          say(
            "  Could not keep the screen on over adb. On USB, turn on Developer options >\n" +
              "  Keep awake while charging; on battery, set a long screen timeout.",
          );
        }
      }
      await ensureAwake();

      if (tracing) {
        const local = path.join(os.tmpdir(), "zk-bench.pbtx");
        fs.writeFileSync(local, perfettoConfig(mode === "full"));
        must(["push", local, TRACE_CONFIG]);
      }

      // The resting temperature every job cools back to: the skin's now, where
      // the phone reports one, unless IDLE_TEMP_C says otherwise.
      const now = battery();
      const rest = thermal();
      gauge = rest.skinC === undefined ? "battery" : "skin";
      const resting = gauge === "skin" ? rest.skinC! : now.tempC;
      idle = process.env.IDLE_TEMP_C ? Number(process.env.IDLE_TEMP_C) : resting;
      if (!process.env.IDLE_TEMP_C && resting > 40) {
        say(
          `  The phone is warm (${gauge} ${resting.toFixed(1)} C), and every job will cool back to\n` +
            "  that. Let it rest first, or set IDLE_TEMP_C.",
        );
      }
      const cooldown =
        maxWaitS > 0
          ? `at least ${minPauseS} s apart, with the ${gauge} within ${delta} C of ${idle.toFixed(1)} C ` +
            `and Android's thermal status none (waiting at most ${maxWaitS} s)`
          : `${minPauseS} s apart, without cooling`;
      const rows: [string, unknown][] = [
        ["measured_at", new Date().toISOString()],
        ["device", facts.name],
        ["brand", facts.brand],
        ["model", facts.model],
        ["soc", facts.soc],
        ["android", facts.android],
        ["sdk", facts.sdk],
        ["build", facts.build],
        ["security_patch", facts.patch],
        ["abi", facts.abi],
        ["memory_mb", facts.memTotalMb],
        ["cores", facts.coreMaxKhz.length],
        ["core_max_mhz", facts.coreMaxKhz.map((khz) => Math.round(khz / 1000)).join(" ")],
        ["browser_package", pkg],
        ["browser_version", facts.chrome],
        ["battery_temp_at_start_c", now.tempC.toFixed(1)],
        ["skin_temp_at_start_c", rest.skinC?.toFixed(1) ?? ""],
        ["cooldown", cooldown],
        ["battery_at_start", `${now.level}%, ${now.plugged}`],
        ["trace", tracing ? mode : "off"],
        ["peak_rss", "VmHWM of Chrome's renderer: the page, its workers and its WebAssembly memory"],
      ];
      fs.writeFileSync(
        path.join(outDir, "device.csv"),
        ["key,value", ...rows.map(([key, value]) => `${key},${cell(value)}`)].join("\n") + "\n",
      );

      say(`  Jobs start ${cooldown}.`);
      return outDir;
    },

    describe() {
      return (
        `${facts.name} (${facts.soc}, Android ${facts.android}, ${facts.memTotalMb} MB), ` +
        `${pkg} ${facts.chrome}: ${clusters(facts.coreMaxKhz)}`
      );
    },

    defaultThreads() {
      return threadSweep(facts.coreMaxKhz);
    },

    prove(request) {
      return proveInBrowser(request, runJob);
    },

    runJob,
    finish,
  };
}

function pickDevice(): string {
  const serials = parseDevices(adb(undefined, ["devices"]).stdout);
  const wanted = process.env.ANDROID_SERIAL;
  if (wanted) {
    if (!serials.includes(wanted)) {
      throw new Error(`ANDROID_SERIAL=${wanted} is not attached; adb sees ${serials.join(", ") || "nothing"}`);
    }
    return wanted;
  }
  if (serials.length === 0) {
    throw new Error(
      "No Android device attached. Connect the phone with USB debugging on, or pair it " +
        "over wireless debugging, and accept the prompt on its screen.",
    );
  }
  // Wireless debugging lists a phone twice; count phones, not entries.
  const phones = new Map<string, string>();
  for (const serial of serials) {
    const id = adb(serial, ["shell", "getprop ro.serialno"]).stdout.trim() || serial;
    if (!phones.has(id)) phones.set(id, serial);
  }
  if (phones.size > 1) {
    throw new Error(`adb sees ${phones.size} devices (${[...phones.values()].join(", ")}); set ANDROID_SERIAL`);
  }
  return [...phones.values()][0]!;
}

/**
 * Perfetto's text config. Light: memory (with peaks), CPU frequency and battery.
 * Full adds the scheduler. Only fields Android 14's perfetto accepts.
 */
function perfettoConfig(full: boolean): string {
  const events = [
    "power/cpu_frequency",
    "thermal/thermal_temperature",
    ...(full
      ? [
          "sched/sched_switch",
          "sched/sched_waking",
          "sched/sched_process_exit",
          "sched/sched_process_free",
          "task/task_newtask",
          "task/task_rename",
          "power/cpu_idle",
        ]
      : []),
  ];
  return `
buffers { size_kb: ${full ? 131072 : 16384} fill_policy: DISCARD }
buffers { size_kb: 8192 fill_policy: DISCARD }
data_sources {
  config {
    name: "linux.ftrace"
    target_buffer: 0
    ftrace_config {
${events.map((event) => `      ftrace_events: "${event}"`).join("\n")}
    }
  }
}
data_sources {
  config {
    name: "linux.process_stats"
    target_buffer: 1
    process_stats_config {
      scan_all_processes_on_start: true
      proc_stats_poll_ms: 1000
    }
  }
}
data_sources {
  config {
    name: "linux.sys_stats"
    target_buffer: 1
    sys_stats_config {
      meminfo_period_ms: 1000
      meminfo_counters: MEMINFO_MEM_AVAILABLE
      meminfo_counters: MEMINFO_SWAP_FREE
      cpufreq_period_ms: 500
    }
  }
}
data_sources {
  config {
    name: "android.power"
    target_buffer: 1
    android_power_config {
      battery_poll_ms: 500
      battery_counters: BATTERY_COUNTER_CAPACITY_PERCENT
      battery_counters: BATTERY_COUNTER_CHARGE
      battery_counters: BATTERY_COUNTER_CURRENT
    }
  }
}
duration_ms: 3600000
write_into_file: true
file_write_period_ms: 2500
flush_period_ms: 10000
`;
}

/** "4 x 1.80 GHz + 3 x 2.42 GHz + 1 x 2.84 GHz" */
function clusters(coreMaxKhz: number[]): string {
  const counts = new Map<number, number>();
  for (const khz of coreMaxKhz) counts.set(khz, (counts.get(khz) ?? 0) + 1);
  return [...counts]
    .sort(([a], [b]) => a - b)
    .map(([khz, count]) => `${count} x ${(khz / 1e6).toFixed(2)} GHz`)
    .join(" + ");
}

// The parsers are exported so they can be checked against captured output.

export function parseDevices(output: string): string[] {
  return output
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.trim().split(/\s+/))
    .filter(([serial, state]) => serial && state === "device")
    .map(([serial]) => serial!);
}

export function parseBattery(output: string): Battery {
  const field = (name: string) => new RegExp(`^\\s*${name}: (.+)$`, "m").exec(output)?.[1]?.trim();
  const powered = ["AC", "USB", "Wireless", "Dock"].filter(
    (source) => field(`${source} powered`) === "true",
  );
  return {
    tempC: Number(field("temperature")) / 10,
    level: Number(field("level")),
    plugged: powered.map((source) => source.toLowerCase()).join("+") || "battery",
  };
}

export function parseThermal(output: string): Thermal {
  const status = /Thermal Status: (\d+)/.exec(output)?.[1];
  const current =
    output.split("Current temperatures from HAL:")[1]?.split("Current cooling devices")[0] ?? output;
  const hottest: Record<string, number> = {};
  for (const match of current.matchAll(/Temperature\{mValue=(-?[\d.]+), mType=(\d+)/g)) {
    const value = Number(match[1]);
    // Some HALs report sentinels for sensors that are not there.
    if (value <= -40 || value >= 150) continue;
    hottest[match[2]!] = Math.max(hottest[match[2]!] ?? value, value);
  }
  // Android's Temperature types: 0 is a CPU, 3 the device's skin.
  return {
    ...(status !== undefined ? { status: Number(status) } : {}),
    ...(hottest["3"] !== undefined ? { skinC: hottest["3"] } : {}),
    ...(hottest["0"] !== undefined ? { cpuC: hottest["0"] } : {}),
  };
}

export function parseCoreMaxKhz(output: string): number[] {
  const cores: number[] = [];
  for (const match of output.matchAll(/cpu(\d+)\/cpufreq\/cpuinfo_max_freq (\d+)/g)) {
    cores[Number(match[1])] = Number(match[2]);
  }
  return cores.filter((khz) => khz > 0);
}

/** Every core first, then only the faster ones, halving: 8, 4, 2, 1 on a 4+3+1 phone. */
export function threadSweep(coreMaxKhz: number[]): number[] {
  const slowest = Math.min(...coreMaxKhz);
  const fast = coreMaxKhz.filter((khz) => khz > slowest).length || coreMaxKhz.length;
  return [...new Set([coreMaxKhz.length, ...halving(fast)])];
}

export function parseProcesses(output: string, pkg: string): { pid: number; name: string }[] {
  const found: { pid: number; name: string }[] = [];
  for (const line of output.split(/\r?\n/)) {
    const match = /^\s*(\d+)\s+(\S+)/.exec(line);
    if (match && match[2]!.startsWith(pkg)) found.push({ pid: Number(match[1]), name: match[2]! });
  }
  return found;
}

export function parseKb(text: string, field: string): number | undefined {
  const match = new RegExp(`^${field}:\\s+(\\d+) kB`, "m").exec(text);
  return match ? Number(match[1]) : undefined;
}

/**
 * The logcat lines about Chrome's processes dying, and what they amount to:
 * `killed` by the low-memory killer or the activity manager, or `crashed`.
 * Android's tidying is left out, since the harness causes it: a force-stop
 * ("stop <package> due to"), a renderer ended as "isolated not needed" once
 * its tab has gone, and the deaths those kills announce.
 */
export function chromeDeaths(log: string, pkg: string): { lines: string[]; outcome?: string } {
  const pidOf = (line: string) => /\[\d+,(\d+),/.exec(line)?.[1];
  const tidying = (line: string) =>
    line.includes("isolated not needed") || line.includes(`stop ${pkg} due to`);
  const about = log
    .split(/\r?\n/)
    .filter(
      (line) =>
        /lowmemorykiller|lmkd|am_kill|am_proc_died|has died|Fatal signal|crash/i.test(line) &&
        (line.includes(pkg) || /chrom/i.test(line)),
    );
  const tidied = new Set(about.filter(tidying).map(pidOf));
  const lines = about.filter(
    (line) => !tidying(line) && !(/am_proc_died/.test(line) && tidied.has(pidOf(line))),
  );
  const killed = lines.some((line) => /lowmemorykiller|lmkd|am_kill/i.test(line));
  const crashed = lines.some((line) => /Fatal signal|crash/i.test(line));
  return { lines, ...(killed ? { outcome: "killed" } : crashed ? { outcome: "crashed" } : {}) };
}

export function parseMeminfoRssKb(output: string): number | undefined {
  const match = /TOTAL RSS:\s+(\d+)/.exec(output);
  return match ? Number(match[1]) : undefined;
}
