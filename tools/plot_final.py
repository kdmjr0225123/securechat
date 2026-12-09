#!/usr/bin/env python3
"""Graphs for the final performance report. Reads the CSVs written by
build/perf_bench (docs/bench/final) and writes PNGs next to them.

    python3 tools/plot_final.py [DIR]
"""
import csv
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

D = sys.argv[1] if len(sys.argv) > 1 else "docs/bench/final"
BLUE, ORANGE = "#257de0", "#f47230"            # categorical slots 1-2 (validated palette)
SEQ = ["#a9cdf5", "#5ea3ec", "#1d5fae"]         # one hue, light -> dark (p50, p95, p99)
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": INK2, "axes.labelcolor": INK,
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlecolor": INK, "legend.frameon": False,
})


def rows(name):
    with open(f"{D}/{name}") as f:
        return list(csv.DictReader(f))


def save(fig, name):
    fig.tight_layout()
    fig.savefig(f"{D}/{name}", dpi=200)
    plt.close(fig)


# 1. throughput vs worker threads
r = rows("throughput_vs_threads.csv")
th = [x["q0_threads"] for x in r]
med = [float(x["msgs_per_s_median"]) / 1000 for x in r]
lo = [m - float(x["msgs_per_s_min"]) / 1000 for m, x in zip(med, r)]
hi = [float(x["msgs_per_s_max"]) / 1000 - m for m, x in zip(med, r)]
fig, ax = plt.subplots(figsize=(6.2, 3.3))
ax.bar(th, med, color=BLUE, width=0.55, yerr=[lo, hi], capsize=4, error_kw={"ecolor": INK2, "lw": 1})
for i, m in enumerate(med):
    ax.text(i, m / 2, f"{m:.0f}k", ha="center", color="white", fontsize=9, fontweight="bold")
ax.set_xlabel("Q0 worker threads (machine has 2 CPU cores)")
ax.set_ylabel("messages / s (thousands)")
ax.set_title("More workers than cores does not add throughput")
ax.grid(axis="x", visible=False)
save(fig, "throughput_vs_threads.png")

# 2. RPC latency per procedure (Login shown in the table: 3 orders of magnitude larger)
r = [x for x in rows("rpc_latency.csv") if not x["procedure"].startswith("Login")]
names = [x["procedure"] for x in r][::-1]
fig, ax = plt.subplots(figsize=(6.2, 3.4))
h = 0.26
for k, (col, lab) in enumerate([("p50_us", "p50"), ("p95_us", "p95"), ("p99_us", "p99")]):
    vals = [float(x[col]) for x in r][::-1]
    ax.barh([i + (1 - k) * h for i in range(len(vals))], vals, height=h - 0.03, color=SEQ[k], label=lab)
ax.set_yticks(range(len(names)), names)
ax.set_xlabel("round-trip latency (µs), TLS + HMAC, loopback")
ax.set_title("Every chat RPC completes in under 0.3 ms at p99")
ax.set_xlim(0, 360)
ax.legend(loc="upper right", ncols=1)
ax.grid(axis="y", visible=False)
save(fig, "rpc_latency.png")

# 3. local vs network (SendMessage)
r = [x for x in rows("local_vs_network.csv") if x["procedure"] == "SendMessage"]
lab = [x["transport"].replace(" (+MAC)", "") for x in r]
fig, ax = plt.subplots(figsize=(6.2, 3.1))
x = range(len(r))
for k, (col, name) in enumerate([("p50_us", "p50"), ("p95_us", "p95"), ("p99_us", "p99")]):
    v = [float(y[col]) for y in r]
    ax.bar([i + (k - 1) * 0.26 for i in x], v, width=0.24, color=SEQ[k], label=name)
    if k == 0:
        for i, vv in enumerate(v):
            ax.text(i - 0.26, vv + 2, f"{vv:.0f}", ha="center", fontsize=8, color=INK)
ax.set_xticks(list(x), lab)
ax.set_ylabel("SendMessage latency (µs)")
ax.set_title("TLS adds ~10 µs per call; Unix vs TCP loopback is a wash")
ax.legend(loc="upper left", ncols=3)
ax.grid(axis="x", visible=False)
save(fig, "local_vs_network.png")

# 4. caches: history cache hit rate vs capacity, and bot cache latency
hc = rows("history_cache.csv")
bc = rows("bot_cache_summary.csv")[0]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.6, 3.0), gridspec_kw={"width_ratios": [1.5, 1]})
caps = [int(x["capacity"]) for x in hc]
hr = [float(x["hit_rate"]) * 100 for x in hc]
a1.plot(caps, hr, color=BLUE, lw=2, marker="o", ms=6)
for c, v in zip(caps, hr):
    a1.annotate(f"{v:.0f}%", (c, v), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8, color=INK)
a1.set_xscale("log", base=2)
a1.set_xticks(caps, [str(c) for c in caps])
a1.set_ylim(0, 100)
a1.set_xlabel("history cache capacity (groups), 100 groups")
a1.set_ylabel("hit rate (%)")
a1.set_title("History cache: Zipf joins")
hit, miss = float(bc["hit_p50_ms"]), float(bc["miss_p50_ms"])
a2.bar(["cache hit", "miss (LLM)"], [hit, miss], color=[BLUE, ORANGE], width=0.55)
a2.set_yscale("log")
a2.set_ylim(0.05, 2000)
for i, v in enumerate([hit, miss]):
    a2.text(i, v * 1.4, f"{v:.2f} ms" if v < 1 else f"{v:.0f} ms", ha="center", fontsize=8, color=INK)
a2.set_ylabel("bot answer latency, p50 (ms, log)")
a2.set_title(f"Bot cache: {float(bc['hit_rate'])*100:.0f}% hits")
a2.grid(axis="x", visible=False)
save(fig, "caches.png")

# 5. scheduler: chat p95 RTT and Q0 p95 wait by configuration
r = rows("scheduler_wait.csv")
lab = [("separate queues" if x["scheduler"] == "multilevel" else "one shared queue") + ("\n+ bot flood" if x["flood"] == "1" else "\nno flood") for x in r]
rtt = [float(x["chat_rtt_p95_ms"]) for x in r]
cols = [BLUE if x["scheduler"] == "multilevel" else ORANGE for x in r]
fig, ax = plt.subplots(figsize=(6.2, 3.2))
ax.bar(range(len(r)), rtt, color=cols, width=0.55)
ax.set_yscale("log")
ax.set_ylim(0.1, 2000)
for i, v in enumerate(rtt):
    ax.text(i, v * 1.35, f"{v:.2f} ms" if v < 10 else f"{v:.0f} ms", ha="center", fontsize=9, color=INK)
ax.set_xticks(range(len(r)), lab, fontsize=9)
ax.set_ylabel("chat round trip, p95 (ms, log)")
ax.set_title("A bot flood only hurts chat when queues are shared")
ax.grid(axis="x", visible=False)
save(fig, "scheduler_wait.png")
print("wrote", ", ".join(["throughput_vs_threads.png", "rpc_latency.png", "local_vs_network.png", "caches.png",
                          "scheduler_wait.png"]))
