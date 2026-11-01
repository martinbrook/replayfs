#!/usr/bin/env python3
"""M1+ dispatch profile: the last build in a .ninja_log, seen from Ninja.

  ninja-log.py NINJA_LOG [--jobs N] [--exec SLICE] [--io IO.TSV]

Ninja's log has start/end ms for each edge, measured by Ninja around the
whole spawned process (fork/exec, wrapper start-up, the action, exit). The
last build is the run of lines after the last place where end times drop
by more than a minute (each build restarts its clock at 0).

With --exec (that build's exec.jsonl slice), each edge is joined to
rfs-exec's own time (key0 + ms) by its first output, and the difference is
what spawning and process start/exit cost per action. With --io, Ninja's own
CPU use (the sampler's ninja_ticks column) shows whether its single thread
is saturated.
"""
import collections
import json
import os
import statistics
import sys


def last_build(path):
    rows = []
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) < 5:
            continue
        rows.append((int(f[0]), int(f[1]), f[3], f[4]))
    cut = 0
    for i in range(1, len(rows)):
        if rows[i - 1][1] - rows[i][1] > 60_000:
            cut = i
    edges = {}
    for start, end, out, h in rows[cut:]:
        edges.setdefault((start, end, h), out)
    return [(s, e, o) for (s, e, _), o in edges.items()]


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    opts = dict(zip(argv[2::2], argv[3::2]))
    jobs = int(opts.get("--jobs", 0)) or None
    edges = last_build(argv[1])
    if not edges:
        sys.exit("no edges in the last build")
    t0 = min(s for s, _, _ in edges)
    t1 = max(e for _, e, _ in edges)
    span = (t1 - t0) / 1000
    durs = [(e - s) / 1000 for s, e, _ in edges]
    w = print
    w(f"# Ninja view: {len(edges):,} edges in the last build\n")
    w(f"- first edge started at +{t0 / 1000:,.0f} s (graph load, startup), last ended at +{t1 / 1000:,.0f} s")
    w(f"- {len(edges) / max(span, 1):,.1f} edges/s over {span:,.0f} s; edge time mean {statistics.mean(durs) * 1000:,.0f} ms, "
      f"median {pct(durs, .5) * 1000:,.0f} ms, p90 {pct(durs, .9) * 1000:,.0f} ms")
    busy = sum(durs)
    if jobs:
        w(f"- slots busy (Ninja's view, spawn included): {100 * busy / (jobs * span):.1f}% of {jobs}")
    # Concurrency from Ninja's view, 60 s buckets.
    nb = int(span // 60) + 1
    conc = [0.0] * nb
    for s, e, _ in edges:
        a, b = (s - t0) / 1000, (e - t0) / 1000
        i = int(a // 60)
        while a < b and i < nb:
            edge = (i + 1) * 60
            conc[i] += min(b, edge) - a
            a, i = edge, i + 1
    conc = [c / 60 for c in conc]
    tenth = max(1, nb // 10)
    w("- running edges by tenth of the build: " + ", ".join(
        f"{sum(conc[i:i + tenth]) / len(conc[i:i + tenth]):.0f}" for i in range(0, nb, tenth)))

    if "--exec" in opts:
        inner = {}
        for line in open(opts["--exec"]):
            if not line.strip():
                continue
            e = json.loads(line)
            outs = e.get("outs") or []
            p = e.get("prof") or {}
            if outs:
                inner[outs[0]] = (e["result"], e["ms"] / 1000 + p.get("key0_us", 0) / 1e6,
                                  e.get("t_main"), e["ts"], p.get("pre_us", 0) / 1e6)
        over = collections.defaultdict(list)
        joined = []
        for s, e, o in edges:
            if o in inner:
                res, t, tm, ts, pre = inner[o]
                over[res].append((e - s) / 1000 - t)
                if tm:
                    joined.append((s / 1000, e / 1000, tm, ts, pre, res))
        w("\n## Outside rfs-exec's own timer (spawn, exec, start-up before key0, exit)\n")
        w("| result | edges | mean ms | median ms | p90 ms | total s |")
        w("|---|---:|---:|---:|---:|---:|")
        for res, xs in sorted(over.items()):
            w(f"| {res} | {len(xs):,} | {statistics.mean(xs) * 1000:,.1f} | {pct(xs, .5) * 1000:,.1f} | "
              f"{pct(xs, .9) * 1000:,.1f} | {sum(xs):,.0f} |")
        if joined:
            # Ninja's clock is relative to its start; ours is wall time. The
            # build's wall-clock start is about min(t_main - start): the
            # fastest edge's spawn-to-main() is near zero.
            base = min(tm - s for s, _, tm, _, _, _ in joined)
            split = collections.defaultdict(lambda: [[], [], []])
            for s, e, tm, ts, pre, res in joined:
                split[res][0].append(tm - s - base)  # spawn + exec + loader
                split[res][1].append(pre)  # main() to key0
                split[res][2].append(base + e - ts)  # log write + exit + reap
            w("\nSplit (wall-clock aligned on the fastest edge, so each figure is within a few ms):\n")
            w("| result | before main() mean/p90 ms | main() to key0 mean ms | log + exit + reap mean/p90 ms |")
            w("|---|---:|---:|---:|")
            for res, (a, b, c) in sorted(split.items()):
                w(f"| {res} | {statistics.mean(a) * 1000:,.1f} / {pct(a, .9) * 1000:,.1f} | {statistics.mean(b) * 1000:,.1f} | "
                  f"{statistics.mean(c) * 1000:,.1f} / {pct(c, .9) * 1000:,.1f} |")
        unmatched = len(edges) - sum(len(x) for x in over.values())
        w(f"\n{unmatched:,} edges not in the exec log (console or phony-like edges, or another output name).")

    if "--io" in opts and os.path.exists(opts["--io"]):
        hdr = None
        rows = []
        for line in open(opts["--io"]):
            if line.startswith("#"):
                hdr = line[1:].split()
                continue
            rows.append(line.rstrip("\n").split("\t"))
        if hdr and "ninja_ticks" in hdr and len(rows) > 1:
            k = hdr.index("ninja_ticks")
            hz = os.sysconf("SC_CLK_TCK")
            pts = [(float(r[0]), int(r[k])) for r in rows if len(r) > k and r[k].isdigit() and int(r[k]) > 0]
            if len(pts) > 1:
                use = [(b[1] - a[1]) / hz / max(b[0] - a[0], 1) for a, b in zip(pts, pts[1:]) if b[1] >= a[1]]
                w(f"\nNinja's own CPU (user+sys of the ninja process): mean {100 * statistics.mean(use):.0f}% of one core, "
                  f"p90 {100 * pct(use, .9):.0f}%, max {100 * max(use):.0f}%.")


if __name__ == "__main__":
    main(sys.argv)
