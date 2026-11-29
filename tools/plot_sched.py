#!/usr/bin/env python3
"""Plot the flood experiment: chat latency over time, separate queues vs one
shared queue. Reads docs/bench/sched_{multilevel,single}.csv (from
build/sched_bench) and writes docs/bench/flood_latency.png.

    python3 tools/plot_sched.py [BENCH_DIR]
"""
import csv
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BLUE, ORANGE = "#257de0", "#f47230"          # categorical slots 1-2 (validated)
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"

d = sys.argv[1] if len(sys.argv) > 1 else "docs/bench"


def load(name):
    t, y, flood_start = [], [], None
    with open(f"{d}/sched_{name}.csv") as f:
        for row in csv.DictReader(f):
            ts, lat, ph = float(row["t_ms"]) / 1000, float(row["latency_ms"]), int(row["phase"])
            if ph == 2 and flood_start is None:
                flood_start = ts
            t.append(ts)
            y.append(lat)
    return t, y, flood_start


def rolling_p95(t, y, window=0.5):
    """p95 over a sliding 0.5 s window, sampled every 0.1 s."""
    pts = sorted(zip(t, y))
    out_t, out_y, step, cur = [], [], 0.1, pts[0][0]
    end = pts[-1][0]
    while cur <= end:
        w = sorted(v for (ts, v) in pts if cur - window < ts <= cur)
        if w:
            out_t.append(cur)
            out_y.append(w[min(len(w) - 1, int(0.95 * (len(w) - 1)))])
        cur += step
    return out_t, out_y


mt, my, fs = load("multilevel")
st, sy, _ = load("single")

fig, ax = plt.subplots(figsize=(8.2, 4.0), dpi=160)
fig.patch.set_facecolor("white")
for spine in ("top", "right"):
    ax.spines[spine].set_visible(False)
for spine in ("left", "bottom"):
    ax.spines[spine].set_color(GRID)
ax.tick_params(colors=INK2, labelsize=8)
ax.grid(axis="y", color=GRID, linewidth=0.8)
ax.set_axisbelow(True)

ax.axvspan(fs, max(mt[-1], st[-1]), color="#f3f3f3", zorder=0)
ax.text(fs + 0.1, 600, "@bot flood: 6 clients", color=INK2, fontsize=8, va="top")
ax.text(0.1, 600, "baseline", color=INK2, fontsize=8, va="top")

for (t, y, color, label) in ((st, sy, ORANGE, "One shared queue"), (mt, my, BLUE, "Separate queues (Q0 / Q1)")):
    ax.scatter(t, y, s=3, color=color, alpha=0.18, linewidths=0, zorder=2)
    rt, ry = rolling_p95(t, y)
    ax.plot(rt, ry, color=color, linewidth=2, label=label + " (rolling p95)", zorder=3)
    # direct label at the right end of each line
    ax.annotate(label, xy=(rt[-1], ry[-1]), xytext=(6, 0), textcoords="offset points",
                color=INK, fontsize=8, va="center")

ax.set_yscale("log")
ax.set_ylim(0.2, 800)
ax.set_xlim(0, max(mt[-1], st[-1]) + 2.4)
ax.set_xlabel("time (s)", color=INK2, fontsize=9)
ax.set_ylabel("chat SendMessage latency (ms, log scale)", color=INK2, fontsize=9)
ax.set_title("Chat latency while the bot is flooded", color=INK, fontsize=11, loc="left", pad=10)
leg = ax.legend(loc="upper left", bbox_to_anchor=(0.0, -0.16), ncol=2, frameon=False, fontsize=8)
for txt in leg.get_texts():
    txt.set_color(INK)
fig.tight_layout()
out = f"{d}/flood_latency.png"
fig.savefig(out, facecolor="white")
print("wrote", out)
