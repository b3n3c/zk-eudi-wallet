#!/usr/bin/env python3
"""Reads the Perfetto traces the phone benchmark records, and draws what they show.

Every job the Android executor runs (`blockchain/scripts/lib/android.ts`) leaves
a Perfetto trace in `traces/` beside its results: the cores' clocks, the SoC's
temperature, the battery's current and charge, and every process's memory.
This finds each proof in its trace, writes what the phone did while it proved
to `trace_summary.csv` beside the results, and draws, into
`benchmark/figures/android/<device>/`:

    threads.png      proving time by threads: bars for a cool start and for a
                     warm one, a line joining the cool ones
    throttling.png   the prime core's clock through a one-thread proof, on a
                     cool phone and on one that proved 30 s before
    sustained.png    ten proofs in a row in one page: each proof's mean clocks
                     and battery current, the SoC's temperature, and the
                     renderer's memory

    python benchmark/device_traces.py
    python benchmark/device_traces.py --device benchmark/results/android/oneplus-kb2003

Needs matplotlib and perfetto (`pip install perfetto`); perfetto downloads
its trace processor the first time it runs.
"""

from __future__ import annotations

import argparse
import csv
import statistics
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.legend_handler import HandlerTuple
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    from matplotlib.ticker import FuncFormatter
    from matplotlib.transforms import ScaledTranslation, blended_transform_factory
    from perfetto.trace_processor import TraceProcessor
except ImportError as missing:  # pragma: no cover - environment dependent
    sys.exit(f"{missing.name} is required:\n    pip install matplotlib perfetto")


ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results" / "android"
FIGURES = ROOT / "figures" / "android"

# Aqua is below 3:1 contrast, so every series also gets a legend entry and a label.
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
# A deeper step of the same blue, for a line drawn over blue bars.
DEEP_BLUE = "#1c5cab"
INK, SECONDARY, MUTED = "#0b0b0b", "#52514e", "#898781"
GRID, BASELINE, SHADE = "#e1e0d9", "#c3c2b7", "#f0efec"

plt.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.sans-serif": ["IBM Plex Sans", "DejaVu Sans"],
        "font.size": 9,
        "axes.edgecolor": BASELINE,
        "axes.labelcolor": SECONDARY,
        "axes.titlesize": 10,
        "axes.titleweight": "600",
        "axes.titlelocation": "left",
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "lines.linewidth": 1.5,
        "lines.solid_capstyle": "round",
        "figure.dpi": 150,
        "savefig.bbox": "tight",
        "savefig.facecolor": "white",
    }
)

# (trace timestamp in ns, value): a counter, which holds until its next sample.
Series = list[tuple[int, float]]

SECOND = 1_000_000_000

COOL = "prover"  # cooled back to the skin's resting temperature before each job
WARM = "prover-30s-pauses"  # 30 s between jobs, whatever the temperature


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


@dataclass
class Clusters:
    """The phone's cores, grouped by the clock they can reach, slowest first."""

    names: list[str]
    cpus: dict[str, list[int]]
    max_khz: dict[str, float]

    @staticmethod
    def of(device: Path) -> Clusters:
        facts = {row["key"]: row["value"] for row in read_csv(device / "device.csv")}
        mhz = [int(value) for value in facts["core_max_mhz"].split()]
        tiers = sorted(set(mhz))
        names = {1: ["all"], 2: ["little", "big"], 3: ["little", "big", "prime"]}.get(
            len(tiers), [f"tier {i}" for i in range(len(tiers))]
        )
        return Clusters(
            names=names,
            cpus={name: [cpu for cpu, top in enumerate(mhz) if top == tier] for name, tier in zip(names, tiers)},
            max_khz={name: tier * 1000.0 for name, tier in zip(names, tiers)},
        )

    @property
    def fast(self) -> list[str]:
        """Every cluster but the slowest: those that decide whether a proof is running."""
        return self.names[1:] or self.names


def mean_over(series: Series, lo: int, hi: int) -> float:
    """Time-weighted mean of a counter over [lo, hi]; nan where it has no sample yet."""
    total = weight = 0.0
    for index, (t, value) in enumerate(series):
        until = series[index + 1][0] if index + 1 < len(series) else hi
        a, b = max(t, lo), min(until, hi)
        if b > a:
            total += value * (b - a)
            weight += b - a
        if t >= hi:
            break
    return total / weight if weight else float("nan")


def binned(series: Series, lo: int, hi: int, step: int) -> list[float]:
    """Time-weighted means of a counter over consecutive bins of `step` ns."""
    edges = list(range(lo, hi, step))
    means, index = [], 0
    for start in edges:
        end = start + step
        total = weight = 0.0
        # Rewind to the sample in force at the bin's start.
        while index > 0 and series[index][0] > start:
            index -= 1
        while index < len(series) and series[index][0] < end:
            t, value = series[index]
            until = series[index + 1][0] if index + 1 < len(series) else end
            a, b = max(t, start), min(until, end)
            if b > a:
                total += value * (b - a)
                weight += b - a
            if until >= end:
                break
            index += 1
        means.append(total / weight if weight else float("nan"))
    return means


class Trace:
    """One job's trace, and the few things this script asks of it."""

    def __init__(self, path: Path):
        self.path = path
        self.tp = TraceProcessor(trace=str(path))
        bounds = self.rows("select start_ts, end_ts from trace_bounds")[0]
        self.start, self.end = bounds.start_ts, bounds.end_ts
        self.khz: dict[int, Series] = {}

    def rows(self, sql: str) -> list:
        return list(self.tp.query(sql))

    def close(self) -> None:
        self.tp.close()

    def series(self, sql: str) -> Series:
        return [(row.ts, row.value) for row in self.rows(sql)]

    def cpu_khz(self, cpu: int) -> Series:
        if cpu not in self.khz:
            self.khz[cpu] = self.series(
                "select c.ts as ts, c.value as value from counter c join cpu_counter_track t "
                f"on c.track_id = t.id where t.name = 'cpufreq' and t.cpu = {cpu} order by c.ts"
            )
        return self.khz[cpu]

    def counter(self, name: str) -> Series:
        return self.series(
            "select c.ts as ts, c.value as value from counter c join counter_track t "
            f"on c.track_id = t.id where t.name = '{name}' order by c.ts"
        )

    def soc_celsius(self) -> Series:
        """The thermal zone the kernel reports most often: on the 8T, the GPU subsystem's."""
        tracks = self.rows(
            "select t.id as id, count(c.id) as n from counter_track t join counter c on c.track_id = t.id "
            "where t.name like '% Temperature' group by t.id order by n desc limit 1"
        )
        if not tracks:
            return []
        return [(t, value / 1000) for t, value in self.series(
            f"select ts, value from counter where track_id = {tracks[0].id} order by ts"
        )]

    def battery_ma(self) -> Series:
        """Battery current in mA, positive while the battery discharges.

        Android specifies microamps, positive when charging; the OnePlus 8T
        reports milliamps, positive when discharging (its charge counter falls
        while they are positive). Tell the two apart by size.
        """
        raw = self.counter("batt.current_ua")
        if not raw:
            return []
        if statistics.median(abs(value) for _, value in raw) < 20_000:
            return raw
        return [(t, -value / 1000) for t, value in raw]

    def renderer(self) -> tuple[Series, float]:
        """Resident memory of Chrome's busiest renderer, in bytes, and its peak."""
        tracks = self.rows(
            "select t.upid as upid, max(c.value) as peak from process_counter_track t "
            "join process p using (upid) join counter c on c.track_id = t.id "
            "where p.name like '%chrome%:sandboxed_process%' and t.name = 'mem.rss.watermark' "
            "group by t.upid order by peak desc limit 1"
        )
        if not tracks:
            return [], float("nan")
        rss = self.series(
            "select c.ts as ts, c.value as value from counter c join process_counter_track t "
            f"on c.track_id = t.id where t.upid = {tracks[0].upid} and t.name = 'mem.rss' order by c.ts"
        )
        return rss, tracks[0].peak

    def cluster_khz(self, clusters: Clusters, name: str) -> list[Series]:
        return [self.cpu_khz(cpu) for cpu in clusters.cpus[name]]

    def proof_end(self, clusters: Clusters) -> int | None:
        """When the last proof ended: the last moment a fast cluster ran near its top clock.

        bb.js keeps every thread it started busy until the proof is done. The
        harness then spends about two seconds reading memory and temperatures,
        at idle clocks, before it stops the trace.
        """
        step = SECOND // 4
        lo = max(self.start, self.end - 90 * SECOND)
        busy = []
        for name in clusters.fast:
            for series in self.cluster_khz(clusters, name):
                means = binned(series, lo, self.end, step)
                busy.append([mean >= 0.6 * clusters.max_khz[name] for mean in means])
        for index in range(len(busy[0]) - 1, -1, -1):
            if any(flags[index] for flags in busy):
                return lo + (index + 1) * step
        return None


def summarise(trace: Trace, clusters: Clusters, lo: int, hi: int, plugged: str) -> dict[str, str]:
    """What the phone did during one proof, [lo, hi] on the trace's clock."""
    out: dict[str, str] = {}
    for name in clusters.names:
        means = [mean_over(series, lo, hi) for series in trace.cluster_khz(clusters, name)]
        out[f"{name}_ghz"] = f"{statistics.fmean(means) / 1e6:.3f}"
    top = clusters.names[-1]
    at_top = []
    for series in trace.cluster_khz(clusters, top):
        means = binned(series, lo, hi, SECOND // 10)
        at_top.append(sum(mean >= 0.97 * clusters.max_khz[top] for mean in means) / max(len(means), 1))
    out[f"{top}_at_top_pct"] = f"{100 * statistics.fmean(at_top):.0f}"

    soc = trace.soc_celsius()
    if soc:
        during = [value for t, value in soc if lo <= t <= hi]
        before = [value for t, value in soc if t <= lo]
        out["soc_start_c"] = f"{before[-1]:.1f}" if before else ""
        out["soc_max_c"] = f"{max(during):.1f}" if during else ""

    current = trace.battery_ma()
    if current:
        drawn = mean_over(current, lo, hi)
        out["battery_ma"] = f"{drawn:.0f}"
        # The charge drawn only means something with nothing charging the phone.
        if plugged == "battery":
            out["charge_mah"] = f"{drawn * (hi - lo) / SECOND / 3600:.2f}"
    return out


SUMMARY_COLUMNS = [
    "session", "credential", "target", "threads", "cold", "run", "prove_ms", "plugged", "skin_start_c",
]


def summarise_device(device: Path, clusters: Clusters) -> list[dict[str, str]]:
    """One row per proof, from every session file with traces."""
    rows: list[dict[str, str]] = []
    sessions = sorted(device.glob("prover*.csv"))
    for session in sessions:
        for job in read_csv(session):
            if not job.get("prove_ms") or not job.get("trace"):
                continue
            path = device / job["trace"]
            if not path.exists():
                print(f"  missing {path.name}; skipped")
                continue
            trace = Trace(path)
            try:
                end = trace.proof_end(clusters)
                if end is None:
                    print(f"  no proof found in {path.name}; skipped")
                    continue
                lo = end - int(job["prove_ms"]) * 1_000_000
                row = {key: job.get(key, "") for key in SUMMARY_COLUMNS}
                row["session"] = session.stem
                row.update(summarise(trace, clusters, lo, end, job.get("plugged", "")))
                row["renderer_peak_mb"] = f"{trace.renderer()[1] / 2**20:.0f}"
                row["trace"] = job["trace"]
                rows.append(row)
            finally:
                trace.close()
        print(f"  {session.name}: {sum(r['session'] == session.stem for r in rows)} proofs")

    sustained = device / "sustained.csv"
    if sustained.exists():
        proofs = [row for row in read_csv(sustained) if row.get("prove_ms")]
        if proofs and (device / proofs[0]["trace"]).exists():
            trace = Trace(device / proofs[0]["trace"])
            try:
                for proof, (lo, hi) in zip(proofs, sustained_windows(trace, clusters, proofs)):
                    row = {key: proof.get(key, "") for key in SUMMARY_COLUMNS}
                    row.update(session="sustained", threads=proof.get("threads_effective", ""),
                               credential="synthetic", target="evm", cold="0")
                    row.update(summarise(trace, clusters, lo, hi, proof.get("plugged", "")))
                    row["renderer_peak_mb"] = ""
                    row["trace"] = proof["trace"]
                    rows.append(row)
            finally:
                trace.close()
            print(f"  sustained.csv: {len(proofs)} proofs")
    return rows


def sustained_windows(trace: Trace, clusters: Clusters, proofs: list[dict[str, str]]) -> list[tuple[int, int]]:
    """Each proof of the sustained run on the trace's clock.

    The rows give each proof's start relative to the first; the trace gives
    when the last one ended. Together they place every one.
    """
    end = trace.proof_end(clusters)
    last = proofs[-1]
    first = end - (int(last["offset_ms"]) + int(last["witness_ms"]) + int(last["prove_ms"])) * 1_000_000
    windows = []
    for proof in proofs:
        lo = first + (int(proof["offset_ms"]) + int(proof["witness_ms"])) * 1_000_000
        windows.append((lo, lo + int(proof["prove_ms"]) * 1_000_000))
    return windows


def write_summary(device: Path, rows: list[dict[str, str]]) -> None:
    columns = SUMMARY_COLUMNS + sorted({key for row in rows for key in row} - set(SUMMARY_COLUMNS) - {"trace"}) + ["trace"]
    with (device / "trace_summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  wrote {device / 'trace_summary.csv'}")


def tidy(ax, grid: str = "y") -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_visible(False)
    ax.tick_params(length=0)
    ax.grid(axis=grid, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def headline(fig, title: str, subtitle: str) -> None:
    """The title says what the figure shows; the lines under it, how it was measured.

    Both sit above the figure's top edge, which `bbox_inches="tight"` keeps.
    """
    lines = subtitle.count("\n") + 1
    for text, points, size, weight, colour in (
        (title, 8 + 12 * lines, 11, "600", INK),
        (subtitle, 6, 8.5, "normal", SECONDARY),
    ):
        fig.text(0.01, 1.0, text, ha="left", va="bottom", fontsize=size, fontweight=weight, color=colour,
                 linespacing=1.4,
                 transform=fig.transFigure + ScaledTranslation(0, points / 72, fig.dpi_scale_trans))


def label(ax, x: float, y: float, text: str, dx: float = 6, ha: str = "left", colour: str = SECONDARY) -> None:
    ax.annotate(text, (x, y), xytext=(dx, 0), textcoords="offset points", ha=ha, va="center",
                fontsize=8, color=colour)


def browser_of(row: dict[str, str]) -> str:
    """ "Google Chrome 154.0.8037.57" -> "Chrome 154" """
    return row.get("browser", "Chrome").replace("Google ", "").split(".")[0]


def draw_sustained(device: Path, clusters: Clusters, name: str, out: Path) -> None:
    proofs = [row for row in read_csv(device / "sustained.csv") if row.get("prove_ms")]
    if not proofs:
        return
    trace = Trace(device / proofs[0]["trace"])
    try:
        windows = sustained_windows(trace, clusters, proofs)
        origin = windows[0][0]
        x = lambda t: (t - origin) / SECOND
        lo, hi = max(trace.start, origin - 6 * SECOND), min(trace.end, windows[-1][1] + 3 * SECOND)
        step = SECOND
        seconds = [x(start + step / 2) for start in range(lo, hi, step)]

        fig, axes = plt.subplots(4, 1, figsize=(7.2, 7.4), sharex=True,
                                 gridspec_kw={"height_ratios": [1.3, 1, 1, 1], "hspace": 0.5})
        clock, heat, memory, current = axes
        fig.subplots_adjust(top=0.93)
        for ax in axes:
            for start, stop in windows:
                ax.axvspan(x(start), x(stop), color=SHADE, linewidth=0, zorder=0)
            tidy(ax)
        right = x(windows[-1][1])

        # The clusters' clocks, as one mean per proof: they are what did not change.
        colours = {"prime": BLUE, "big": ORANGE, "little": AQUA}
        for cluster in reversed(clusters.names):
            series = trace.cluster_khz(clusters, cluster)
            colour = colours.get(cluster, MUTED)
            for index, (start, stop) in enumerate(windows):
                ghz = statistics.fmean(mean_over(one, start, stop) for one in series) / 1e6
                clock.hlines(ghz, x(start), x(stop), color=colour, linewidth=2.2,
                             label=(f"{cluster}: {len(clusters.cpus[cluster])} x "
                                    f"{clusters.max_khz[cluster] / 1e6:.2f} GHz") if index == 0 else None)
        clock.set_ylim(0, 3.2)
        clock.set_ylabel("mean clock while\nproving (GHz)")
        clock.legend(loc="lower left", frameon=False, ncol=3, fontsize=8, bbox_to_anchor=(0, 1.13),
                     handlelength=1.5, borderaxespad=0)
        on_top = blended_transform_factory(clock.transData, clock.transAxes)
        for proof, (start, stop) in zip(proofs, windows):
            clock.text((x(start) + x(stop)) / 2, 1.03, f"{int(proof['prove_ms']) / 1000:.1f}",
                       transform=on_top, ha="center", va="bottom", fontsize=8, color=INK)

        soc = trace.soc_celsius()
        if soc:
            celsius = binned(soc, lo, hi, step)
            heat.plot(seconds, celsius, color=BLUE)
            heat.set_ylabel("SoC\ntemperature (°C)")
            heat.set_ylim(35, 53)
            heat.set_yticks([35, 40, 45, 50])
            first = mean_over(soc, origin, origin + SECOND)
            hottest = max(value for t, value in soc if windows[0][0] <= t <= windows[-1][1])
            heat.annotate(f"{first:.0f} °C as the first proof began", (0, first), xytext=(4, -10),
                          textcoords="offset points", ha="left", va="top", fontsize=8, color=SECONDARY)
            label(heat, right, hottest, f"up to {hottest:.0f} °C")

        # MB as the results count them: MiB, as the kernel reports VmHWM.
        rss, peak = trace.renderer()
        if rss:
            memory.step([x(t) for t, _ in rss if lo <= t <= hi], [v / 2**20 for t, v in rss if lo <= t <= hi],
                        where="post", color=BLUE)
            memory.set_ylim(0, peak / 2**20 * 1.25)
            memory.set_ylabel("renderer\nmemory (MB)")
            memory.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:,.0f}"))
            after_first = mean_over(rss, windows[0][1], windows[0][1] + SECOND) / 2**20
            memory.annotate(f"{after_first:,.0f} MB after the first proof", (x(windows[0][1]), after_first),
                            xytext=(4, -10), textcoords="offset points", ha="left", va="top", fontsize=8,
                            color=SECONDARY)
            label(memory, right, peak / 2**20, f"peak {peak / 2**20:,.0f} MB")

        drawn = trace.battery_ma()
        charges: list[float] = []
        if drawn:
            currents = [mean_over(drawn, start, stop) for start, stop in windows]
            for milliamps, (start, stop) in zip(currents, windows):
                current.hlines(milliamps, x(start), x(stop), color=BLUE, linewidth=2.2)
            current.set_ylim(0, max(currents) * 1.3)
            current.set_ylabel("battery current\nwhile proving (mA)")
            label(current, right, currents[-1], f"{statistics.median(currents):.0f} mA")
            if proofs[0].get("plugged") == "battery":
                charges = [ma * (stop - start) / SECOND / 3600 for ma, (start, stop) in zip(currents, windows)]
        current.set_xlabel("seconds since the first proof began")
        current.set_xlim(x(lo), right + 18)

        first_s = int(proofs[0]["prove_ms"]) / 1000
        rest_s = statistics.median(int(p["prove_ms"]) for p in proofs[1:]) / 1000
        power = "on battery" if proofs[0].get("plugged") == "battery" else "on USB"
        headline(
            fig,
            f"{len(proofs)} proofs in a row: the phone heats up, the proving time holds",
            f"{name} {power}, {browser_of(proofs[0])}, {proofs[0].get('threads_effective', '')} threads, "
            f"one page. Shaded: proving; above each proof, its time in seconds.\n"
            f"The first takes {first_s:.1f} s, the rest {rest_s:.1f} s"
            + (f"; each draws {statistics.median(charges):.1f} mAh from the battery." if charges else "."),
        )
        fig.savefig(out)
        plt.close(fig)
        print(f"  wrote {out}")
    finally:
        trace.close()


def pick(rows: list[dict[str, str]], runs: set[str] | None = None) -> dict[str, str] | None:
    """The run with the median proving time among one configuration's runs."""
    chosen = [row for row in rows if runs is None or row["run"] in runs]
    if not chosen:
        return None
    return sorted(chosen, key=lambda row: int(row["prove_ms"]))[len(chosen) // 2]


def one_thread(device: Path, session: str) -> list[dict[str, str]]:
    path = device / f"{session}.csv"
    if not path.exists():
        return []
    return [row for row in read_csv(path) if row["threads"] == "1" and row["target"] == "evm"
            and row.get("cold") == "0" and row["credential"] == "synthetic" and row.get("prove_ms")]


def draw_throttling(device: Path, clusters: Clusters, name: str, out: Path) -> None:
    cool = pick(one_thread(device, COOL))
    # The warm session's first round started cool; its later ones did not.
    warm = pick(one_thread(device, WARM), runs={"2", "3", "4", "5"})
    if not cool or not warm:
        return
    top = clusters.names[-1]
    top_ghz = clusters.max_khz[top] / 1e6
    fig, (clock, heat) = plt.subplots(2, 1, figsize=(7.2, 4.9), sharex=True,
                                      gridspec_kw={"height_ratios": [1.3, 1], "hspace": 0.35})
    fig.subplots_adjust(top=0.97)
    step = SECOND // 2
    held: dict[str, float] = {}
    longest = 0.0
    for row, colour, who in ((cool, BLUE, "cool start"), (warm, ORANGE, "30 s after the previous proof")):
        trace = Trace(device / row["trace"])
        try:
            end = trace.proof_end(clusters)
            lo = end - int(row["prove_ms"]) * 1_000_000
            # The last bin straddles the proof's end, which is known to a quarter second.
            ghz = [value / 1e6 for value in binned(trace.cluster_khz(clusters, top)[0], lo, end, step)][:-1]
            seconds = [(i * step + step / 2) / SECOND for i in range(len(ghz))]
            longest = max(longest, seconds[-1])
            held[who] = statistics.median(ghz)
            clock.plot(seconds, ghz, color=colour, linewidth=2, label=who)
            label(clock, seconds[-1], held[who],
                  f"{held[who]:.2f} GHz, {int(row['prove_ms']) / 1000:.1f} s", colour=INK)
            soc = trace.soc_celsius()
            if soc:
                celsius = binned(soc, lo, end, step)[:-1]
                heat.plot(seconds, celsius, color=colour, linewidth=2)
                label(heat, seconds[0], celsius[0], f"{celsius[0]:.0f} °C", dx=-6, ha="right")
        finally:
            trace.close()
    clock.set_ylim(2.0, 3.0)
    clock.set_yticks([2.0, 2.2, 2.4, 2.6, 2.8, 3.0])
    clock.set_ylabel(f"{top} core clock (GHz)")
    clock.legend(loc="lower left", frameon=False, fontsize=8)
    heat.set_ylabel("SoC temperature (°C)")
    heat.set_xlabel("seconds into the proof")
    heat.set_xlim(-6, longest * 1.22)
    for ax in (clock, heat):
        tidy(ax)
    slower = 100 * (int(warm["prove_ms"]) / int(cool["prove_ms"]) - 1)
    headline(
        fig,
        f"On a warm phone the {top} core is held at {held['30 s after the previous proof']:.2f} GHz, "
        f"and a one-thread proof takes {slower:.0f}% longer",
        f"{name} on USB, {browser_of(cool)}. The proof's one thread runs on the {top} core, whose top clock "
        f"is {top_ghz:.2f} GHz.\nThe median run of each session; the warm one started 30 s after the "
        "previous proof ended.",
    )
    fig.savefig(out)
    plt.close(fig)
    print(f"  wrote {out}")


def proving_times(device: Path, session: str, runs: set[str] | None = None) -> dict[int, list[float]]:
    """Proving times in seconds by thread count, for the synthetic credential's warm-cache proofs."""
    path = device / f"{session}.csv"
    if not path.exists():
        return {}
    by: dict[int, list[float]] = {}
    for row in read_csv(path):
        if (row["target"] == "evm" and row.get("cold") == "0" and row["credential"] == "synthetic"
                and row.get("prove_ms") and (runs is None or row["run"] in runs)):
            by.setdefault(int(row["threads"]), []).append(int(row["prove_ms"]) / 1000)
    return by


def draw_threads(device: Path, clusters: Clusters, name: str, out: Path) -> None:
    cool = proving_times(device, COOL)
    warm = proving_times(device, WARM, runs={"2", "3", "4", "5"})
    if not cool:
        return
    threads = sorted(cool)  # more threads to the right
    cool_s = [statistics.median(cool[n]) for n in threads]
    warm_s = [statistics.median(warm[n]) if warm.get(n) else None for n in threads]

    # The warm bar goes on the left of each pair: the line joining the cool
    # bars then clears it wherever proving time falls, and passes behind it
    # where the time levels off.
    width, gap = 0.36, 0.015
    cool_x = [i + width / 2 + gap for i in range(len(threads))]
    warm_x = [i - width / 2 - gap for i in range(len(threads))]

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    fig.subplots_adjust(top=0.97)
    ax.bar(cool_x, cool_s, width, color=BLUE, zorder=2)
    ax.bar([x for x, v in zip(warm_x, warm_s) if v is not None], [v for v in warm_s if v is not None],
           width, color=ORANGE, zorder=3)
    ax.plot(cool_x, cool_s, color=DEEP_BLUE, linewidth=1.8, zorder=2.5, marker="o", markersize=6.5,
            markerfacecolor=DEEP_BLUE, markeredgecolor="white", markeredgewidth=1.5)

    for x, value in zip(cool_x, cool_s):
        ax.annotate(f"{value:.1f} s", (x, value), xytext=(0, -9), textcoords="offset points",
                    ha="center", va="top", fontsize=8, fontweight="600", color="white", zorder=4)
    slower = []
    for x, value, base in zip(warm_x, warm_s, cool_s):
        if value is None:
            continue
        slower.append(100 * (value / base - 1))
        ax.annotate(f"{value:.1f} s\n+{slower[-1]:.0f}%", (x, value), xytext=(0, -5), textcoords="offset points",
                    ha="center", va="top", fontsize=8, color=INK, linespacing=1.3, zorder=4)

    ax.set_xticks(range(len(threads)), [str(n) for n in threads])
    ax.set_xlim(-0.6, len(threads) - 0.4)
    ax.set_ylim(0, max(v for v in cool_s + warm_s if v is not None) * 1.1)
    ax.set_xlabel("threads")
    ax.set_ylabel("proving time (s)")
    tidy(ax)
    cool_key = (Patch(color=BLUE), Line2D([], [], color=DEEP_BLUE, marker="o", markersize=5,
                                          markeredgecolor="white"))
    ax.legend([cool_key, Patch(color=ORANGE)],
              ["cool start (median of 5)", "30 s after the previous proof (median of 4)"],
              handler_map={tuple: HandlerTuple(ndivide=1)}, loc="upper right", frameon=False, fontsize=8)

    big = sum(len(clusters.cpus[c]) for c in clusters.fast)
    little = len(clusters.cpus[clusters.names[0]]) if len(clusters.names) > 1 else 0
    best = min(range(len(threads)), key=lambda i: cool_s[i])
    headline(
        fig,
        f"{threads[best]} threads prove as fast as any; a warm phone takes "
        f"{min(slower):.0f}–{max(slower):.0f}% longer" if slower else f"{threads[best]} threads prove fastest",
        f"{name}, {browser_of(read_csv(device / f'{COOL}.csv')[0])}. {big} threads run on the "
        f"{' and '.join(clusters.fast)} cores; {big + little} add the {little} little ones.\n"
        "Median proving time of 5 proofs from a cool start, and of 4 started 30 s after the previous one.",
    )
    fig.savefig(out)
    plt.close(fig)
    print(f"  wrote {out}")


def report(rows: list[dict[str, str]], clusters: Clusters) -> None:
    """The medians worth reading off, per session and configuration."""
    top = clusters.names[-1]
    keys = sorted({(row["session"], row["threads"], row["target"], row["credential"], row["cold"]) for row in rows},
                  key=lambda key: (key[0], -int(key[1] or 0), key[2], key[3], key[4]))
    print(f"\n  {'session':18} {'configuration':26} {'prove':>7} {top + ' GHz':>10} {top + ' at top':>12} {'SoC max':>8} {'mA':>5} {'mAh':>5}")
    for key in keys:
        chosen = [row for row in rows if (row["session"], row["threads"], row["target"], row["credential"], row["cold"]) == key]
        med = lambda column: statistics.median(float(row[column]) for row in chosen if row.get(column))
        has = lambda column: any(row.get(column) for row in chosen)
        name = f"{key[3]} {key[2]} {key[1]}t" + (" cold" if key[4] == "1" else "")
        print(
            f"  {key[0]:18} {name:26} {med('prove_ms') / 1000:6.1f}s {med(top + '_ghz'):10.2f} "
            f"{med(top + '_at_top_pct'):11.0f}% {med('soc_max_c') if has('soc_max_c') else float('nan'):7.1f}C "
            f"{med('battery_ma') if has('battery_ma') else float('nan'):5.0f} "
            f"{med('charge_mah') if has('charge_mah') else float('nan'):5.1f}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--device", type=Path, action="append",
                        help="a device's results directory (default: every one under results/android)")
    args = parser.parse_args()

    devices = args.device or sorted(path.parent for path in RESULTS.glob("*/device.csv"))
    if not devices:
        sys.exit(f"no device results under {RESULTS}")
    for device in devices:
        facts = {row["key"]: row["value"] for row in read_csv(device / "device.csv")}
        name = facts.get("device", device.name)
        clusters = Clusters.of(device)
        print(f"{name}: {device}")
        rows = summarise_device(device, clusters)
        if rows:
            write_summary(device, rows)
            report(rows, clusters)
        figures = FIGURES / device.name
        figures.mkdir(parents=True, exist_ok=True)
        if (device / "sustained.csv").exists():
            draw_sustained(device, clusters, name, figures / "sustained.png")
        draw_throttling(device, clusters, name, figures / "throttling.png")
        draw_threads(device, clusters, name, figures / "threads.png")


if __name__ == "__main__":
    main()
