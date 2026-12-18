#!/usr/bin/env python3
"""Turns the benchmark CSVs in `benchmark/results/` into figures and a summary table.

    python benchmark/plot.py
    python benchmark/plot.py --results benchmark/results --out benchmark/figures

Only matplotlib is required.
"""

from __future__ import annotations

import argparse
import csv
import statistics
import sys
import time
from pathlib import Path

try:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
except ImportError:  # pragma: no cover - environment dependent
    sys.exit(
        "matplotlib is required for the figures:\n"
        "    pip install matplotlib\n\n"
        "The CSVs in benchmark/results are the raw record and are readable "
        "without it."
    )


INK = "#14181a"
MUTED = "#5b625d"
LINE = "#dfe3dd"
ACCENT = "#0d6455"
CIPHER = "#6b5316"
SPONSOR = "#2f6f8f"
ARM_COLOUR = {"A": "#9aa39d", "B": CIPHER, "C": ACCENT, "D": SPONSOR}

plt.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.sans-serif": ["IBM Plex Sans", "DejaVu Sans"],
        "font.size": 9,
        "axes.edgecolor": LINE,
        "axes.labelcolor": INK,
        "axes.titlesize": 11,
        "axes.titleweight": "600",
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "figure.dpi": 150,
        "savefig.bbox": "tight",
        "savefig.facecolor": "white",
    }
)

Rows = list[dict[str, str]]


def read(path: Path) -> Rows:
    if not path.exists():
        sys.exit(f"missing {path} — run the harness first:\n    cd blockchain && npx hardhat run scripts/benchmark.ts")
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def tidy_axes(ax) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", color=LINE, linewidth=0.8)
    ax.set_axisbelow(True)


def horizontal_grid(ax) -> None:
    """For a barh panel: grid lines along x, none along y."""
    ax.grid(axis="y", visible=False)
    ax.grid(axis="x", color=LINE, linewidth=0.8)


def annotate(ax, text: str, xy, offset, **kwargs) -> None:
    kwargs.setdefault("color", INK)
    ax.annotate(text, xy, textcoords="offset points", xytext=offset, **kwargs)


def millions(value: float, _pos=None) -> str:
    """Gas axes run to millions; full digits collide and read as noise."""
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if value >= 1_000:
        return f"{value / 1_000:.0f}k"
    return f"{value:.0f}"


def millions_fine(value: float, _pos=None) -> str:
    """For an axis spanning a narrow band, where fewer decimals repeat themselves.

    Three, because matplotlib may step such an axis by 5,000, and two decimals
    print 4,215,000 and 4,220,000 alike.
    """
    return f"{value / 1_000_000:.3f}M"


def phases_of(timing_rows: Rows) -> dict[str, list[float]]:
    phases: dict[str, list[float]] = {}
    for row in timing_rows:
        phases.setdefault(row["phase"], []).append(float(row["ms"]))
    return phases


def steady_gas(gas_rows: Rows, arm: str, operation: str, must_contain: str = "") -> int | None:
    """The one measured row for an arm's steady state.

    A row with `gas_used` 0 records a configuration that was *rejected* — a
    bundle that did not fit, an account that could not pay its own prefund —
    and is a finding rather than a cost, so it must never be read as one.
    """
    for row in gas_rows:
        if row["arm"] != arm or row["operation"] != operation:
            continue
        if must_contain and must_contain not in row["configuration"]:
            continue
        used = int(row["gas_used"])
        if used > 0:
            return used
    return None


def figure_arms(gas_rows: Rows, out: Path) -> dict[str, int]:
    """The arms, and the decomposition they exist to give."""
    wanted = {
        "A": ("A", "transfer", ""),
        "B": ("B", "transferWithProof", ""),
        "C": ("C", "handleOps", "steady"),
        "D": ("D", "handleOps", "steady state, metered"),
    }
    values: dict[str, int] = {}
    for arm, (a, op, contains) in wanted.items():
        found = steady_gas(gas_rows, a, op, contains)
        if found is not None:
            values[arm] = found

    if not {"A", "B", "C"} <= values.keys():
        print("  (skipping arms figure: not all three arms present)")
        return values

    arms = "ABCD" if "D" in values else "ABC"
    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(8.4, 3.6), width_ratios=[1.25, 1])

    all_labels = {
        "A": "A\nEOA transfer",
        "B": "B\nZK, no AA",
        "C": "C\nZK, with AA",
        "D": "D\nsponsored",
    }
    labels = [all_labels[k] for k in arms]
    heights = [values[k] for k in arms]
    bars = ax.bar(labels, heights, color=[ARM_COLOUR[k] for k in arms], width=0.62)
    for bar, height in zip(bars, heights):
        annotate(
            ax,
            f"{height:,}",
            (bar.get_x() + bar.get_width() / 2, height),
            (0, 4),
            ha="center",
            fontsize=8.5,
        )
    ax.set_ylabel("gas")
    ax.set_title("Gas per transfer, by architecture")
    ax.yaxis.set_major_formatter(millions)
    tidy_axes(ax)

    layers = [
        ("on-chain ZK\nidentity (B−A)", values["B"] - values["A"], CIPHER),
        ("Account\nAbstraction (C−B)", values["C"] - values["B"], ACCENT),
    ]
    if "D" in values:
        layers.append(("sponsorship\n(D−C)", values["D"] - values["C"], SPONSOR))

    ax2.barh(
        [name for name, _, _ in layers],
        [value for _, value, _ in layers],
        color=[colour for _, _, colour in layers],
        height=0.5,
    )
    tallest = arms[-1]
    total = values[tallest]
    for index, value in enumerate([value for _, value, _ in layers]):
        annotate(
            ax2,
            f"{value:,}  ({value / total * 100:.1f}% of {tallest})",
            (value, index),
            (6, 0),
            va="center",
            fontsize=8.5,
        )
    ax2.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(nbins=4))
    ax2.set_xlabel("gas")
    ax2.set_title("What each layer costs")
    ax2.xaxis.set_major_formatter(millions)
    ax2.set_xlim(0, max(value for _, value, _ in layers) * 1.62)
    tidy_axes(ax2)
    horizontal_grid(ax2)

    fig.tight_layout()
    fig.savefig(out / "arms.png")
    plt.close(fig)
    return values


def figure_bundle(bundle_rows: Rows, out: Path, tx_cap: int | None = None) -> None:
    """The property an EOA architecture cannot produce: amortisation."""
    if not bundle_rows:
        print("  (skipping bundle figure: no rows)")
        return

    sizes = [int(r["bundle_size"]) for r in bundle_rows]
    per_op = [int(r["gas_per_op"]) for r in bundle_rows]
    total = [int(r["total_gas"]) for r in bundle_rows]

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(8.4, 3.4))

    ax.plot(sizes, per_op, marker="o", color=ACCENT, linewidth=1.8, markersize=5)
    for x, y in zip(sizes, per_op):
        ax.annotate(
            f"{y:,}",
            (x, y),
            textcoords="offset points",
            xytext=(0, 7),
            ha="center",
            fontsize=8,
            color=MUTED,
        )
    ax.set_xlabel("operations per bundle")
    ax.set_ylabel("gas per operation")
    ax.set_title("Bundling amortises the fixed cost")
    ax.set_xticks(sizes)
    # A band a few tens of thousands wide against values in the millions.
    ax.yaxis.set_major_formatter(millions_fine)
    tidy_axes(ax)

    ax2.plot(sizes, total, marker="o", color=CIPHER, linewidth=1.8, markersize=5)
    ax2.set_xlabel("operations per bundle")
    ax2.set_ylabel("total gas")
    ax2.set_title("Total cost of one bundle")
    ax2.set_xticks(sizes)
    ax2.yaxis.set_major_formatter(millions)

    # The ceiling is the point of this panel: the sweep stops where one more
    # operation would not fit in a transaction.
    if tx_cap:
        ax2.axhline(tx_cap, color=INK, linestyle="--", linewidth=1.1, alpha=0.7)
        annotate(
            ax2,
            f"EIP-7825 transaction cap  {tx_cap / 1_000_000:.1f}M",
            (sizes[0], tx_cap),
            (2, 5),
            fontsize=8,
        )
        head_room = tx_cap / (total[-1] / sizes[-1])
        ax2.annotate(
            f"{int(head_room)} operations fit",
            (sizes[-1], total[-1]),
            textcoords="offset points",
            xytext=(-6, -14),
            ha="right",
            fontsize=8,
            color=MUTED,
        )
        ax2.set_ylim(0, tx_cap * 1.12)
    tidy_axes(ax2)

    fig.tight_layout()
    fig.savefig(out / "bundle.png")
    plt.close(fig)

    if len(per_op) > 1:
        saving = (1 - per_op[-1] / per_op[0]) * 100
        print(
            f"  bundling {sizes[0]} -> {sizes[-1]}: "
            f"{per_op[0]:,} -> {per_op[-1]:,} gas/op ({saving:.1f}% lower)"
        )


def figure_timing(timing_rows: Rows, out: Path) -> None:
    """Median with the observed range.

    Bars with min-max whiskers rather than a box plot: the spread across runs
    is a few tens of milliseconds against a twelve-second median, so every box
    collapsed to a line.
    """
    if not timing_rows:
        print("  (skipping timing figure: no rows)")
        return

    phases = phases_of(timing_rows)

    names = sorted(phases, key=lambda p: statistics.median(phases[p]))
    medians = [statistics.median(phases[n]) for n in names]
    lows = [median - min(phases[n]) for n, median in zip(names, medians)]
    highs = [max(phases[n]) - median for n, median in zip(names, medians)]

    fig, ax = plt.subplots(figsize=(7.0, 2.6))
    positions = range(len(names))
    ax.barh(
        list(positions),
        medians,
        xerr=[lows, highs],
        color=[ACCENT if "proof" in n else CIPHER for n in names],
        height=0.46,
        error_kw={"ecolor": INK, "capsize": 3, "elinewidth": 1},
    )
    for index, (name, median) in enumerate(zip(names, medians)):
        samples = phases[name]
        annotate(
            ax,
            f"{median:,.0f} ms   (n={len(samples)}, {min(samples):,.0f}–{max(samples):,.0f})",
            (median, index),
            (8, 0),
            va="center",
            fontsize=8.5,
        )

    ax.set_yticks(list(positions))
    ax.set_yticklabels([n.replace("_", " ") for n in names])
    ax.set_xlabel("milliseconds")
    ax.set_title("Client-side time, in Node")
    ax.set_xlim(0, max(medians) * 1.75)
    tidy_axes(ax)
    horizontal_grid(ax)

    fig.tight_layout()
    fig.savefig(out / "timing.png")
    plt.close(fig)

    for name in names:
        samples = phases[name]
        print(
            f"  {name:<22} n={len(samples)}  "
            f"median {statistics.median(samples):,.0f}ms  "
            f"min {min(samples):,.0f}  max {max(samples):,.0f}"
        )


def read_optional(path: Path) -> Rows:
    """A CSV from one of the other scripts, which may not have been run."""
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# compare.csv: what authorises the transfer, cheapest first.
SCHEMES = [
    ("ecdsa", "ECDSA key (SimpleAccount)"),
    ("p256-native", "P-256 key, precompile"),
    ("p256-solidity", "P-256 key, in Solidity"),
    ("groth16", "Groth16, same statement"),
    ("none", "proof carried, not checked"),
    ("ultrahonk-no-zk-optimized", "UltraHonk no-ZK, optimised"),
    ("ultrahonk-zk-optimized", "UltraHonk ZK, optimised"),
    ("ultrahonk-no-zk", "UltraHonk no-ZK, default"),
    ("ultrahonk-zk", "UltraHonk ZK, default (shipped)"),
]
INTRINSIC = 21_000
SEGMENTS = [
    ("intrinsic", "transaction base", "#c9cec9"),
    ("calldata", "calldata (EIP-2028)", SPONSOR),
    ("verifier", "proof verification", CIPHER),
    ("rest", "EntryPoint, account, transfer", ACCENT),
    ("floor", "EIP-7623 calldata floor (binds)", "#9aa39d"),
]


def compare_row(rows: Rows, scheme: str, operation: str) -> dict[str, str] | None:
    for row in rows:
        if row["scheme"] == scheme and row["operation"] == operation:
            return row
    return None


def floor_bound(total: int, calldata_gas: int) -> bool:
    """EIP-7623: a transaction pays at least 21,000 plus ten gas per calldata
    token, which is 2.5x the EIP-2028 price of the same calldata. When that
    floor is what was charged, the receipt says nothing about execution."""
    return abs(total - (INTRINSIC + 2.5 * calldata_gas)) <= 1


def decompose(rows: Rows, scheme: str, operation: str = "steady") -> dict[str, int] | None:
    """One operation, split into what the chain charged it for.

    Proof verification is read off the verifier called alone, as a
    transaction of its own: its receipt less the base cost and its calldata.
    Everything the operation cost beyond that, the calldata and the base cost
    is the EntryPoint, the account and the transfer -- including, for a key,
    the signature check.
    """
    row = compare_row(rows, scheme, operation)
    if row is None:
        return None
    total = int(row["gas_used"])
    calldata = int(row["calldata_gas"] or 0)
    if calldata and floor_bound(total, calldata):
        return {"total": total, "floor": total}
    verifier = 0
    verify = compare_row(rows, scheme, "verify")
    if verify is not None:
        verifier = int(verify["gas_used"]) - INTRINSIC - int(verify["calldata_gas"])
    return {
        "total": total,
        "intrinsic": INTRINSIC,
        "calldata": calldata,
        "verifier": verifier,
        "rest": total - INTRINSIC - calldata - verifier,
    }


def stacked_barh(ax, items: list[tuple[str, dict[str, int]]]) -> None:
    drawn: set[str] = set()
    for index, (_, parts) in enumerate(items):
        left = 0
        for key, _, colour in SEGMENTS:
            value = parts.get(key, 0)
            if value <= 0:
                continue
            ax.barh(index, value, left=left, color=colour, height=0.56)
            drawn.add(key)
            left += value
        annotate(ax, f"{parts['total']:,}", (parts["total"], index), (6, 0), va="center", fontsize=8.5)
    ax.set_yticks(list(range(len(items))))
    ax.set_yticklabels([label for label, _ in items])
    ax.invert_yaxis()
    # In SEGMENTS order, whatever order the bars happened to draw them in.
    ax.legend(
        handles=[Patch(color=colour, label=label) for key, label, colour in SEGMENTS if key in drawn],
        frameon=False,
        fontsize=8,
        loc="upper right",
    )


def figure_compare(rows: Rows, out: Path) -> None:
    """The same transfer through the same EntryPoint, authorised by different things."""
    items = [
        (label, parts)
        for key, label in SCHEMES
        if (parts := decompose(rows, key)) is not None
    ]
    if not items:
        print("  (skipping comparison figure: no compare.csv)")
        return

    fig, ax = plt.subplots(figsize=(8.4, 0.4 * len(items) + 1.4))
    stacked_barh(ax, items)
    eoa = compare_row(rows, "eoa", "steady")
    if eoa is not None:
        ax.axvline(int(eoa["gas_used"]), color=INK, linestyle=":", linewidth=1)
        annotate(ax, "EOA transfer", (int(eoa["gas_used"]), len(items) - 0.4), (4, 0), fontsize=8, color=MUTED)
    ax.set_xlabel("gas per transfer, steady state, one operation per bundle")
    ax.set_title("What authorising the same transfer costs")
    ax.xaxis.set_major_formatter(millions)
    ax.set_xlim(0, max(parts["total"] for _, parts in items) * 1.16)
    tidy_axes(ax)
    horizontal_grid(ax)
    fig.tight_layout()
    fig.savefig(out / "compare.png")
    plt.close(fig)


VERIFIERS = [
    ("groth16", "Groth16"),
    ("ultrahonk-no-zk-optimized", "UltraHonk no-ZK, optimised"),
    ("ultrahonk-zk-optimized", "UltraHonk ZK, optimised"),
    ("ultrahonk-no-zk", "UltraHonk no-ZK, default"),
    ("ultrahonk-zk", "UltraHonk ZK, default (shipped)"),
]


def figure_verifiers(rows: Rows, out: Path) -> None:
    """verify() alone: the proof's calldata against the verifier's execution."""
    items = []
    for key, label in VERIFIERS:
        row = compare_row(rows, key, "verify")
        if row is None:
            continue
        total = int(row["gas_used"])
        calldata = int(row["calldata_gas"])
        items.append(
            (
                f"{label}\n{int(row['signature_bytes']):,}-byte proof",
                {
                    "total": total,
                    "intrinsic": INTRINSIC,
                    "calldata": calldata,
                    "verifier": total - INTRINSIC - calldata,
                },
            )
        )
    if not items:
        print("  (skipping verifier figure: no verify rows in compare.csv)")
        return

    fig, ax = plt.subplots(figsize=(8.4, 0.5 * len(items) + 1.3))
    stacked_barh(ax, items)
    ax.set_xlabel("gas for verify() as a transaction of its own, nine public inputs")
    ax.set_title("Verifying the proof: same key, different contracts")
    ax.xaxis.set_major_formatter(millions)
    ax.set_xlim(0, max(parts["total"] for _, parts in items) * 1.16)
    tidy_axes(ax)
    horizontal_grid(ax)
    fig.tight_layout()
    fig.savefig(out / "verifiers.png")
    plt.close(fig)


def figure_prover(rows: Rows, out: Path) -> None:
    """What proving costs the holder's device: threads, and what else moves it."""
    if not rows:
        print("  (skipping prover figure: no prover.csv)")
        return

    seconds: dict[int, list[float]] = {}
    memory: dict[int, list[int]] = {}
    for row in rows:
        if row["credential"] == "synthetic" and row["target"] == "evm":
            threads = int(row["threads"])
            seconds.setdefault(threads, []).append(float(row["prove_ms"]) / 1000)
            memory.setdefault(threads, []).append(int(row["max_rss_mb"]))
    threads = sorted(seconds)
    medians = [statistics.median(seconds[t]) for t in threads]

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.7), width_ratios=[1.3, 1])
    ax.errorbar(
        threads,
        medians,
        yerr=[
            [m - min(seconds[t]) for t, m in zip(threads, medians)],
            [max(seconds[t]) - m for t, m in zip(threads, medians)],
        ],
        marker="o",
        color=ACCENT,
        linewidth=1.8,
        markersize=5,
        ecolor=INK,
        elinewidth=1,
        capsize=3,
        label="measured (median, min–max)",
    )
    if 1 in seconds:
        single = statistics.median(seconds[1])
        ax.plot(
            threads,
            [single / t for t in threads],
            linestyle="--",
            color=MUTED,
            linewidth=1,
            label="perfect scaling from one thread",
        )
    for t, m in zip(threads, medians):
        annotate(ax, f"{m:.1f} s\n{max(memory[t]):,} MB", (t, m), (7, 2), fontsize=7.5, va="bottom")
    ax.set_xscale("log", base=2)
    ax.set_xticks(threads)
    ax.set_xticklabels([str(t) for t in threads])
    ax.set_xlabel("prover threads (WebAssembly workers)")
    ax.set_ylabel("seconds to prove")
    ax.set_title("Proving time against threads")
    ax.set_ylim(0, max(max(v) for v in seconds.values()) * 1.25)
    ax.legend(frameon=False, fontsize=8)
    tidy_axes(ax)

    top = max(threads)
    configurations = [
        ("synthetic", "evm", "synthetic\nZK"),
        ("synthetic", "evm-no-zk", "synthetic\nno ZK"),
        ("real-pid", "evm", "real PID\nZK"),
    ]
    labels, heights, spreads, notes = [], [], [], []
    for credential, target, label in configurations:
        taken = [
            row
            for row in rows
            if row["credential"] == credential and row["target"] == target and int(row["threads"]) == top
        ]
        if not taken:
            continue
        values = [float(row["prove_ms"]) / 1000 for row in taken]
        median = statistics.median(values)
        labels.append(f"{label}\n{int(taken[0]['signed_bytes']):,} B signed")
        heights.append(median)
        spreads.append((median - min(values), max(values) - median))
        notes.append(f"{median:.1f} s, {max(int(row['max_rss_mb']) for row in taken):,} MB")
    bars = ax2.bar(
        labels,
        heights,
        yerr=[[low for low, _ in spreads], [high for _, high in spreads]],
        color=[ACCENT, CIPHER, SPONSOR][: len(labels)],
        width=0.6,
        error_kw={"ecolor": INK, "capsize": 3, "elinewidth": 1},
    )
    for bar, note in zip(bars, notes):
        annotate(ax2, note, (bar.get_x() + bar.get_width() / 2, bar.get_height()), (0, 8), ha="center", fontsize=8)
    ax2.set_ylabel("seconds to prove")
    ax2.set_title(f"At {top} threads")
    ax2.set_ylim(0, max(heights) * 1.3)
    ax2.tick_params(axis="x", labelsize=7.5)
    tidy_axes(ax2)

    fig.tight_layout()
    fig.savefig(out / "prover.png")
    plt.close(fig)


def gate_colour(step: str) -> str:
    if "SHA-256" in step:
        return CIPHER
    if "ECDSA" in step:
        return ACCENT
    return "#9aa39d"


def figure_circuit(rows: Rows, out: Path) -> None:
    """Where the circuit's gates go, by step of main."""
    if not rows:
        print("  (skipping circuit figure: no circuit_gates.csv)")
        return
    total = next(int(row["gates"]) for row in rows if row["step"] == "total")
    padded = next(int(row["gates"]) for row in rows if row["step"].startswith("dyadic"))
    steps = [
        (row["step"], int(row["gates"]))
        for row in rows
        if row["step"] != "total" and not row["step"].startswith("dyadic")
    ]
    large = [(step, gates) for step, gates in steps if gates >= 0.01 * total]
    small = [(step, gates) for step, gates in steps if gates < 0.01 * total]
    if small:
        large.append((f"{len(small)} smaller steps together", sum(gates for _, gates in small)))
    large.sort(key=lambda item: item[1], reverse=True)

    fig, ax = plt.subplots(figsize=(8.4, 0.34 * len(large) + 1.4))
    ax.barh(
        list(range(len(large))),
        [gates for _, gates in large],
        color=[gate_colour(step) for step, _ in large],
        height=0.6,
    )
    for index, (_, gates) in enumerate(large):
        annotate(ax, f"{gates:,}  ({100 * gates / total:.1f}%)", (gates, index), (6, 0), va="center", fontsize=8)
    ax.set_yticks(list(range(len(large))))
    ax.set_yticklabels([step for step, _ in large], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("UltraHonk gates")
    ax.set_title(
        f"Where the {total:,} gates go: padded to $2^{{{padded.bit_length() - 1}}}$, "
        f"{100 * total / padded:.0f}% full"
    )
    ax.xaxis.set_major_formatter(millions)
    ax.set_xlim(0, large[0][1] * 1.35)
    tidy_axes(ax)
    horizontal_grid(ax)
    fig.tight_layout()
    fig.savefig(out / "circuit.png")
    plt.close(fig)


def figure_headroom(rows: Rows, out: Path) -> None:
    """How far the signed-bytes buffer can grow, and what each step costs."""
    if not rows:
        print("  (skipping headroom figure: no headroom.csv)")
        return
    sizes = sorted({int(row["signing_input_bytes"]) for row in rows})
    per = {size: [row for row in rows if int(row["signing_input_bytes"]) == size] for size in sizes}
    gates = [int(per[s][0]["gates"]) for s in sizes]
    padded = [int(per[s][0]["circuit_size"]) for s in sizes]
    prove = [statistics.median(float(row["prove_ms"]) / 1000 for row in per[s]) for s in sizes]
    memory = [max(int(row["max_rss_mb"]) for row in per[s]) for s in sizes]
    gas = [statistics.median(int(row["verify_gas"]) for row in per[s]) for s in sizes]
    gas_optimised = [statistics.median(int(row["verify_gas_optimized"]) for row in per[s]) for s in sizes]
    captured = next((int(row["captured_pid_signed_bytes"]) for row in rows if row.get("captured_pid_signed_bytes")), None)

    fig, (ax, ax2, ax3) = plt.subplots(1, 3, figsize=(10.8, 3.4))

    def mark_captured(axis) -> None:
        if captured is not None:
            axis.axvline(captured, color=INK, linestyle=":", linewidth=1)

    ax.plot(sizes, gates, marker="o", color=ACCENT, linewidth=1.8, markersize=5)
    for power in sorted(set(padded)):
        ax.axhline(power, color=MUTED, linestyle="--", linewidth=1)
        annotate(ax, f"$2^{{{power.bit_length() - 1}}}$", (sizes[0], power), (0, 3), fontsize=8, color=MUTED)
    mark_captured(ax)
    if captured is not None:
        annotate(
            ax,
            f"captured PID\n{captured:,} bytes",
            (captured, max(max(padded), max(gates)) * 0.9),
            (4, 0),
            fontsize=7.5,
            color=MUTED,
            va="top",
        )
    ax.set_xlabel("signed-bytes buffer (SIGNING_INPUT_LEN)")
    ax.set_ylabel("gates")
    ax.set_title("Circuit size")
    ax.yaxis.set_major_formatter(millions)
    ax.set_ylim(0, max(max(padded), max(gates)) * 1.12)
    tidy_axes(ax)

    ax2.plot(sizes, prove, marker="o", color=CIPHER, linewidth=1.8, markersize=5)
    for index, (size, seconds, megabytes) in enumerate(zip(sizes, prove, memory)):
        # Alternately above and below the line: neighbouring sizes sit close.
        above = index % 2 == 0
        annotate(
            ax2,
            f"{seconds:.1f} s\n{megabytes:,} MB",
            (size, seconds),
            (0, 7) if above else (0, -9),
            ha="center",
            va="bottom" if above else "top",
            fontsize=7.5,
        )
    mark_captured(ax2)
    ax2.set_xlabel("signed-bytes buffer (SIGNING_INPUT_LEN)")
    ax2.set_ylabel("seconds to prove (median)")
    ax2.set_title("Proving, and peak memory")
    ax2.set_ylim(0, max(prove) * 1.35)
    tidy_axes(ax2)

    ax3.plot(sizes, gas, marker="o", color=CIPHER, linewidth=1.8, markersize=5, label="default template (shipped)")
    ax3.plot(sizes, gas_optimised, marker="o", color=ACCENT, linewidth=1.8, markersize=5, label="optimised template")
    for series in (gas, gas_optimised):
        for index in (0, len(sizes) - 1):
            annotate(ax3, f"{series[index]:,.0f}", (sizes[index], series[index]), (0, 6), ha="center", fontsize=7)
    mark_captured(ax3)
    ax3.set_xlabel("signed-bytes buffer (SIGNING_INPUT_LEN)")
    ax3.set_ylabel("gas for verify()")
    ax3.set_title("Verifying on chain")
    ax3.yaxis.set_major_formatter(millions)
    ax3.set_ylim(0, max(gas) * 1.2)
    ax3.legend(frameon=False, fontsize=8)
    tidy_axes(ax3)

    for axis in (ax, ax2, ax3):
        axis.set_xticks(sizes)
        axis.tick_params(axis="x", labelsize=7.5)

    fig.tight_layout()
    fig.savefig(out / "headroom.png")
    plt.close(fig)


def extra_summary(
    compare_rows: Rows,
    prover_rows: Rows,
    gate_rows: Rows,
    headroom_rows: Rows,
) -> list[str]:
    lines: list[str] = []

    if compare_rows:
        lines += [
            "## What authorising the same transfer costs",
            "",
            "| Scheme | First operation | Steady state | of which proof verification |",
            "| --- | ---: | ---: | ---: |",
        ]
        for key, label in SCHEMES:
            steady = decompose(compare_rows, key)
            if steady is None:
                continue
            first = compare_row(compare_rows, key, "first")
            verifying = (
                "floor-bound" if "floor" in steady else f"{steady['verifier']:,}" if steady["verifier"] else "—"
            )
            lines.append(
                f"| {label} | {int(first['gas_used']):,} | {steady['total']:,} | {verifying} |"
                if first is not None
                else f"| {label} | — | {steady['total']:,} | {verifying} |"
            )
        lines.append("")

        verify_rows = [row for row in compare_rows if row["operation"] == "verify"]
        if verify_rows:
            lines += [
                "## verify() alone",
                "",
                "| Verifier | Proof bytes | Gas used | Calldata gas | Execution | Forward (estimateGas) |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
            for row in verify_rows:
                used = int(row["gas_used"])
                calldata = int(row["calldata_gas"])
                lines.append(
                    f"| {row['scheme']} | {int(row['signature_bytes']):,} | {used:,} | {calldata:,} | "
                    f"{used - INTRINSIC - calldata:,} | {int(row['gas_required']):,} |"
                )
            lines.append("")

        repeats = [row for row in compare_rows if row["operation"] == "verify-repeat"]
        if repeats:
            lines += [
                "## Proofs of one statement",
                "",
                "| Verifier | Proofs | verify() range | Spread | gas − calldata gas |",
                "| --- | ---: | --- | ---: | --- |",
            ]
            for scheme in sorted({row["scheme"] for row in repeats}):
                taken = [row for row in repeats if row["scheme"] == scheme]
                used = [int(row["gas_used"]) for row in taken]
                residual = sorted({int(row["gas_used"]) - int(row["calldata_gas"]) for row in taken})
                lines.append(
                    f"| {scheme} | {len(taken)} | {min(used):,}–{max(used):,} | {max(used) - min(used):,} | "
                    + (f"{residual[0]:,} for every proof" if len(residual) == 1 else ", ".join(f"{r:,}" for r in residual))
                    + " |"
                )
            lines.append("")

        prague = [row for row in compare_rows if row["operation"] == "verify-prague"]
        if prague:
            lines += [
                "## Prague against Osaka (EIP-7883 repriced MODEXP)",
                "",
                "| Verifier | Prague | Osaka | Osaka adds |",
                "| --- | ---: | ---: | ---: |",
            ]
            for row in prague:
                osaka = compare_row(compare_rows, row["scheme"], "verify")
                if osaka is None:
                    continue
                before, after = int(row["gas_used"]), int(osaka["gas_used"])
                lines.append(f"| {row['scheme']} | {before:,} | {after:,} | {after - before:,} |")
            lines.append("")

        sweep = [row for row in compare_rows if row["operation"] == "verify-sweep"]
        if sweep:
            lines += ["## Groth16 by public-input count", "", "| Public inputs | verify() gas |", "| ---: | ---: |"]
            for row in sweep:
                lines.append(f"| {row['public_inputs']} | {int(row['gas_used']):,} |")
            lines.append("")

    if prover_rows:
        lines += [
            "## Proving",
            "",
            "| Credential | Target | Threads | n | Prove median (s) | Min–max (s) | Witness (s) | Init (s) | Peak memory (MB) |",
            "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |",
        ]
        keys = sorted(
            {(row["credential"], row["target"], int(row["threads"])) for row in prover_rows},
            key=lambda k: (k[0] != "synthetic", k[1] != "evm", -k[2]),
        )
        for credential, target, threads in keys:
            taken = [
                row
                for row in prover_rows
                if row["credential"] == credential and row["target"] == target and int(row["threads"]) == threads
            ]
            prove = [float(row["prove_ms"]) / 1000 for row in taken]
            lines.append(
                f"| {credential} ({int(taken[0]['signed_bytes']):,} B) | {target} | {threads} | {len(taken)} | "
                f"{statistics.median(prove):.2f} | {min(prove):.2f}–{max(prove):.2f} | "
                f"{statistics.median(float(row['witness_ms']) for row in taken) / 1000:.2f} | "
                f"{statistics.median(float(row['init_ms']) for row in taken) / 1000:.2f} | "
                f"{max(int(row['max_rss_mb']) for row in taken):,} |"
            )
        lines.append("")

    if gate_rows:
        lines += ["## The circuit", "", "| Step | ACIR opcodes | Gates | Share |", "| --- | ---: | ---: | ---: |"]
        for row in gate_rows:
            opcodes = f"{int(row['acir_opcodes']):,}" if row["acir_opcodes"] else ""
            share = f"{row['share_percent']}%" if row["share_percent"] else ""
            lines.append(f"| {row['step']} | {opcodes} | {int(row['gates']):,} | {share} |")
        lines.append("")

    if headroom_rows:
        lines += [
            "## Headroom: the signed-bytes buffer",
            "",
            "| Buffer (bytes) | Gates | Padded to | Prove median (s) | Peak memory (MB) | verify() default | verify() optimised | Fits the captured PID |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
        for size in sorted({int(row["signing_input_bytes"]) for row in headroom_rows}):
            taken = [row for row in headroom_rows if int(row["signing_input_bytes"]) == size]
            padded = int(taken[0]["circuit_size"])
            lines.append(
                f"| {size:,} | {int(taken[0]['gates']):,} | 2^{padded.bit_length() - 1} | "
                f"{statistics.median(float(row['prove_ms']) for row in taken) / 1000:.2f} | "
                f"{max(int(row['max_rss_mb']) for row in taken):,} | "
                f"{statistics.median(int(row['verify_gas']) for row in taken):,.0f} | "
                f"{statistics.median(int(row['verify_gas_optimized']) for row in taken):,.0f} | "
                f"{taken[0]['fits_captured_pid'] or '—'} |"
            )
        lines.append("")

    return lines


def write_summary(
    bundle_rows: Rows,
    timing_rows: Rows,
    size_rows: Rows,
    arms,
    gas_rows: Rows,
    out: Path,
    extra: list[str] | None = None,
) -> None:
    lines = ["# Benchmark summary", ""]

    if {"A", "B", "C"} <= arms.keys():
        lines += [
            "## The arms",
            "",
            "| Arm | What it is | Gas |",
            "| --- | --- | ---: |",
            f"| A | plain EOA transfer, identity checked off chain | {arms['A']:,} |",
            f"| B | ZK identity verified on chain, no AA | {arms['B']:,} |",
            f"| C | the same identity through ERC-4337 | {arms['C']:,} |",
        ]
        if "D" in arms:
            lines.append(
                f"| D | the same again, paid for by a paymaster | {arms['D']:,} |"
            )
        lines += [
            "",
            f"- on-chain ZK identity costs **{arms['B'] - arms['A']:,} gas** (B − A)",
            f"- Account Abstraction costs **{arms['C'] - arms['B']:,} gas** (C − B)",
            f"- AA is **{(arms['C'] - arms['B']) / arms['C'] * 100:.1f}%** of arm C's total",
        ]
        if "D" in arms:
            sponsorship = arms["D"] - arms["C"]
            unmetered = steady_gas(gas_rows, "D", "handleOps", "unmetered")
            lines.append(
                f"- sponsorship costs **{sponsorship:,} gas** (D − C), "
                f"**{sponsorship / arms['D'] * 100:.2f}%** of arm D's total"
            )
            if unmetered is not None:
                lines.append(
                    f"- of which the per-account budget is **{arms['D'] - unmetered:,} gas** "
                    f"(the `postOp` that books what was spent); sponsorship without "
                    f"metering costs **{unmetered - arms['C']:,} gas**"
                )
            lines.append(
                "- and the account paid **nothing**, so nobody had to fund an "
                "address that identifies them"
            )
        lines.append("")

    if bundle_rows:
        lines += ["## Bundling", "", "| Ops | Total gas | Gas per op |", "| ---: | ---: | ---: |"]
        for row in bundle_rows:
            lines.append(
                f"| {row['bundle_size']} | {int(row['total_gas']):,} | {int(row['gas_per_op']):,} |"
            )
        lines.append("")

    if timing_rows:
        lines += ["## Client-side time", "", "| Phase | n | Median (ms) | Min | Max |", "| --- | ---: | ---: | ---: | ---: |"]
        for name, samples in sorted(phases_of(timing_rows).items()):
            lines.append(
                f"| {name.replace('_', ' ')} | {len(samples)} | "
                f"{statistics.median(samples):,.0f} | {min(samples):,.0f} | {max(samples):,.0f} |"
            )
        lines.append("")

    if size_rows:
        lines += ["## Sizes", "", "| Artifact | Bytes |", "| --- | ---: |"]
        for row in size_rows:
            lines.append(f"| {row['artifact'].replace('_', ' ')} | {int(row['bytes']):,} |")
        lines.append("")

    lines += extra or []
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", default="benchmark/results", type=Path)
    parser.add_argument("--out", default="benchmark/figures", type=Path)
    args = parser.parse_args()

    results: Path = args.results
    out: Path = args.out
    started = time.time() - 1
    out.mkdir(parents=True, exist_ok=True)

    gas_rows = read(results / "gas.csv")
    bundle_rows = sorted(
        read(results / "bundle.csv"), key=lambda r: int(r["bundle_size"])
    )
    timing_rows = read(results / "timing.csv")
    size_rows = read(results / "size.csv")

    print(f"Reading {results}")
    meta = {row["key"]: row["value"] for row in read(results / "meta.csv")}
    tx_cap = int(meta["transaction_gas_cap"]) if "transaction_gas_cap" in meta else None

    # Written by the other scripts, each of which may not have been run.
    compare_rows = read_optional(results / "compare.csv")
    prover_rows = read_optional(results / "prover.csv")
    gate_rows = read_optional(results / "circuit_gates.csv")
    headroom_rows = read_optional(results / "headroom.csv")

    arms = figure_arms(gas_rows, out)
    figure_bundle(bundle_rows, out, tx_cap)
    figure_timing(timing_rows, out)
    figure_compare(compare_rows, out)
    figure_verifiers(compare_rows, out)
    figure_prover(prover_rows, out)
    figure_circuit(gate_rows, out)
    figure_headroom(headroom_rows, out)
    write_summary(
        bundle_rows,
        timing_rows,
        size_rows,
        arms,
        gas_rows,
        out,
        extra_summary(compare_rows, prover_rows, gate_rows, headroom_rows),
    )

    written = sorted(path.name for path in out.glob("*.png") if path.stat().st_mtime >= started)
    print(f"\nWrote {out}/: {', '.join(written + ['summary.md'])}")


if __name__ == "__main__":
    main()
