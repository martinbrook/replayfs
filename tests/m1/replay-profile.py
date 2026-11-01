#!/usr/bin/env python3
"""M1+ replay profile (plan P1): where a replay's time goes.

  replay-profile.py SLICE [--jobs N] [--wall SECONDS] [--io IO.TSV]

SLICE is the exec.jsonl slice of one replay build (coverage.sh's
steps/replay.jsonl). Every line carries rfs-exec's `prof` object. Prints a
Markdown report:

- action time by phase, summed over actions (CPU-ish seconds; divide by the
  concurrency for a wall-clock share), and what is left of the build's wall
  time (Ninja graph load, process spawn, idle slots);
- read checks by where the path is (out/, source tree, host) and how it was
  observed, with hash-cache hits and bytes hashed;
- the rules that cost most;
- disk and pressure samples, if coverage.sh's sampler ran (--io).
"""
import collections
import json
import re
import sys


def rule_key(rule):
    return re.sub(r"^m\.[^.]+\.", "m.*.", rule or "?")


def fmt_s(us):
    return f"{us / 1e6:,.0f}"


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "-"


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    path, opts = argv[1], dict(zip(argv[2::2], argv[3::2]))
    jobs = int(opts.get("--jobs", 0)) or None
    wall = float(opts.get("--wall", 0)) or None

    results = collections.Counter()
    phase = collections.Counter()  # microseconds
    verify = collections.defaultdict(lambda: [0, 0])  # where.obs -> [n, us]
    hc = collections.defaultdict(collections.Counter)  # where -> counters
    rules = collections.defaultdict(lambda: [0, 0, 0])  # rule -> [n, us, verify us]
    n = files = copied = seeded = rec_bytes = records = 0
    first = last = None
    spans = []  # (start, end) of every action, for the concurrency timeline
    for line in open(path):
        if not line.strip():
            continue
        e = json.loads(line)
        results[e["result"]] += 1
        p = e.get("prof")
        if p is None:
            continue
        n += 1
        total_us = e["ms"] * 1000 + p["key0_us"]
        end = e["ts"]
        start = end - total_us / 1e6
        first = start if first is None else min(first, start)
        last = end if last is None else max(last, end)
        spans.append((start, end))
        v_us = sum(t for _, t in p["verify"].values())
        known = p["key0_us"] + p["records_us"] + v_us + p["replay_us"] + p["seed_us"]
        phase["key0 (hash argv[0])"] += p["key0_us"]
        phase["load records"] += p["records_us"]
        phase["check reads"] += v_us
        phase["write outputs"] += p["replay_us"]
        phase["seed hash cache"] += p["seed_us"]
        # Misses: tracing the real command; hits: logging, stdout, exit.
        phase["run + record (misses)" if e["result"] != "hit" else "other (hits)"] += max(0, total_us - known)
        for k, (cnt, t) in p["verify"].items():
            verify[k][0] += cnt
            verify[k][1] += t
        for where, c in p["verify_hc"].items():
            hc[where].update(c)
        hc["key0"].update(p["key0_hc"])
        files += p["files"]
        copied += p["copied"]
        seeded += p["seeded"]
        rec_bytes += p["record_bytes"]
        records += p["records"]
        r = rules[rule_key(e.get("rule"))]
        r[0] += 1
        r[1] += total_us
        r[2] += v_us

    out = []
    w = out.append
    span = (last - first) if first is not None else 0
    w(f"# Replay profile: {sum(results.values())} actions "
      f"({', '.join(f'{k} {v}' for k, v in sorted(results.items()))})\n")
    if wall:
        w(f"Build wall time {wall:,.0f} s; actions ran from +{wall - span:,.0f} s "
          f"(before that: Ninja graph load and startup) for {span:,.0f} s.")
    if jobs and span:
        busy = sum(phase.values()) / 1e6
        w(f"Action time {busy:,.0f} s over {jobs} slots x {span:,.0f} s = "
          f"{pct(busy, jobs * span)} slot use (the rest: Ninja, process spawn, idle slots).")
    w("")
    tot = sum(phase.values())
    w("| phase | action-seconds | share |" + (f" ~wall s at -j{jobs} |" if jobs else ""))
    w("|---|---:|---:|" + ("---:|" if jobs else ""))
    for k, us in phase.most_common():
        w(f"| {k} | {fmt_s(us)} | {pct(us, tot)} |" + (f" {us / 1e6 / jobs:,.0f} |" if jobs else ""))
    w(f"\nRecords: {records:,} read, {rec_bytes / 1e9:,.1f} GB of JSON "
      f"({rec_bytes / max(records, 1) / 1e3:,.0f} KB each).")
    w(f"Outputs: {files:,} files written, {copied:,} by byte copy (rest reflinked); {seeded:,} hash-cache seeds.\n")

    w("## Read checks\n")
    w("| where.observation | checks | seconds | us/check |")
    w("|---|---:|---:|---:|")
    for k, (cnt, t) in sorted(verify.items(), key=lambda kv: -kv[1][1]):
        w(f"| {k} | {cnt:,} | {fmt_s(t)} | {t / max(cnt, 1):,.0f} |")
    w("\nHash cache (file contents; `key0` = argv[0]):\n")
    w("| where | hits | misses | GB hashed | hash s | lookup s |")
    w("|---|---:|---:|---:|---:|---:|")
    for where, c in sorted(hc.items()):
        w(f"| {where} | {c['hit']:,} | {c['miss']:,} | {c['bytes'] / 1e9:,.1f} | "
          f"{fmt_s(c['hash_us'])} | {fmt_s(c['lookup_us'])} |")

    w("\n## Costliest rules\n")
    w("| rule | actions | action-seconds | of which read checks |")
    w("|---|---:|---:|---:|")
    for k, (cnt, t, v) in sorted(rules.items(), key=lambda kv: -kv[1][1])[:15]:
        w(f"| `{k}` | {cnt:,} | {fmt_s(t)} | {pct(v, t)} |")

    if spans and jobs:
        # Running actions per 60 s bucket (time-weighted), to tell idle slots
        # (dependency chains, Ninja) from slow actions.
        b = 60.0
        nb = int(span // b) + 1
        busy = [0.0] * nb
        for st, en in spans:
            i = int((st - first) // b)
            while st < en and i < nb:
                edge = first + (i + 1) * b
                busy[i] += min(en, edge) - st
                st, i = edge, i + 1
        conc = [x / b for x in busy]
        w("\n## Concurrency (running actions, 60 s buckets)\n")
        for lo, hi in [(0, 1), (1, jobs // 4), (jobs // 4, jobs // 2), (jobs // 2, jobs - 1), (jobs - 1, jobs + 1)]:
            m = sum(1 for c in conc if lo <= c < hi)
            w(f"- {lo}-{hi} running: {m} min ({pct(m, nb)})")
        tenth = max(1, nb // 10)
        w("- by tenth of the build: " + ", ".join(
            f"{sum(conc[i:i + tenth]) / len(conc[i:i + tenth]):.0f}" for i in range(0, nb, tenth)))

    if "--io" in opts:
        rows = [l.split("\t") for l in open(opts["--io"]) if l.strip() and not l.startswith("#")]
        if len(rows) > 1:
            # ts, reads, sectors_read, writes, sectors_written, io_some_avg10, io_full_avg10, cached_kb
            t0, t1 = float(rows[0][0]), float(rows[-1][0])
            d = lambda i: (float(rows[-1][i]) - float(rows[0][i])) / max(t1 - t0, 1)
            some = [float(r[5]) for r in rows]
            full = [float(r[6]) for r in rows]
            w("\n## Disk (all virtio disks, averaged over the replay)\n")
            w(f"- reads {d(1):,.0f}/s, {d(2) * 512 / 1e6:,.1f} MB/s; writes {d(3):,.0f}/s, {d(4) * 512 / 1e6:,.1f} MB/s")
            w(f"- I/O pressure: some {sum(some) / len(some):.0f}% (max {max(some):.0f}), "
              f"full {sum(full) / len(full):.0f}% (max {max(full):.0f})")
            w(f"- page cache {float(rows[0][7]) / 1e6:,.0f} GB at start, {float(rows[-1][7]) / 1e6:,.0f} GB at end")
    print("\n".join(out))


if __name__ == "__main__":
    main(sys.argv)
