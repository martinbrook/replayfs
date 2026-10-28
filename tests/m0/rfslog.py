#!/usr/bin/env python3
"""Helpers for tests/m0/aosp-exit-test.sh.

  rfslog.py slice LOG FROM TO        print exec.jsonl lines [FROM, TO) (line numbers)
  rfslog.py summary SLICE            counts per result + top uncacheable/failed reasons
  rfslog.py count SLICE RESULT       number of actions with that result
  rfslog.py outs SLICE [RESULT]      declared outputs of those actions, one per line
  rfslog.py reasons SLICE            "reason<TAB>count", most common first
  rfslog.py coverage SLICE [TOP]     M1 coverage report (Markdown): cacheable %, uncacheable
                                     actions by rule and by reason
  rfslog.py hash DIR LIST            "sha256  path" for each path in LIST (MISSING if absent)
  rfslog.py diff A B [EXCLUDE]       paths whose hash differs between two hash files
  rfslog.py deps DIR HEADER          outputs whose `ninja -t deps` (stdin) list HEADER
  rfslog.py noinput                  targets in `ninja -t query` (stdin) whose edge has
                                     no inputs besides order-only ones
"""
import collections
import hashlib
import json
import os
import re
import sys


def entries(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def reason_key(r):
    # Collapse paths so reasons group: "reads /usr/x/y" -> "reads /usr/x/..."
    return re.sub(r"(/[^/\s:]+/[^/\s:]+)/\S+", r"\1/...", r)


def rule_key(rule):
    # Soong module-scoped rules are m.<module>_<variant>.<name>: group by name.
    return re.sub(r"^m\.[^.]+\.", "m.*.", rule or "?")


def coverage(es, top):
    """Plan section 4, M1: share of actions that are cacheable. Cacheable =
    hit or miss (recorded). Failed actions are listed apart: a failed build
    stops anyway. Console-pool actions never reach rfs-exec's log."""
    c = collections.Counter(e["result"] for e in es)
    ok = c["hit"] + c["miss"]
    denom = ok + c["uncacheable"]
    pct = 100.0 * ok / denom if denom else 0.0
    out = [f"# Coverage: {pct:.2f}% cacheable ({ok}/{denom})", ""]
    out.append("| result | actions |\n|---|---|")
    out += [f"| {k} | {v} |" for k, v in sorted(c.items())]
    bad = [e for e in es if e["result"] == "uncacheable"]
    by_rule = collections.Counter(rule_key(e.get("rule")) for e in bad)
    all_rule = collections.Counter(rule_key(e.get("rule")) for e in es)
    out += ["", "## Uncacheable by rule", "", "| rule | uncacheable | of | example output |", "|---|---|---|---|"]
    ex = {}
    for e in bad:
        ex.setdefault(rule_key(e.get("rule")), (e.get("outs") or ["?"])[0])
    for r, n in by_rule.most_common(40):
        o = ex[r].replace(top.rstrip("/") + "/", "") if top else ex[r]
        out.append(f"| `{r}` | {n} | {all_rule[r]} | `{o}` |")
    # An action counts once per reason class, so the table sums to more than
    # the number of uncacheable actions when an action has several.
    by_reason = collections.Counter()
    for e in bad:
        for r in {reason_key(x) for x in e.get("uncacheable") or []}:
            by_reason[r.replace(top.rstrip("/"), "$TOP") if top else r] += 1
    out += ["", "## Uncacheable by reason (actions)", "", "| reason | actions |", "|---|---|"]
    out += [f"| `{r}` | {n} |" for r, n in by_reason.most_common(40)]
    failed = [e for e in es if e["result"] == "failed"]
    if failed:
        out += ["", f"## Failed ({len(failed)})", ""]
        out += [f"- `{rule_key(e.get('rule'))}` exit {e.get('exit')}: `{(e.get('outs') or ['?'])[0]}`" for e in failed[:20]]
    return "\n".join(out) + "\n"


def main(argv):
    cmd = argv[1]
    if cmd == "slice":
        log, lo, hi = argv[2], int(argv[3]), int(argv[4])
        with open(log) as f:
            for i, l in enumerate(f):
                if lo <= i < hi:
                    sys.stdout.write(l)
    elif cmd == "summary":
        es = entries(argv[2])
        c = collections.Counter(e["result"] for e in es)
        print("  " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())) + f" (total {len(es)})")
        bad = [e for e in es if e["result"] in ("uncacheable", "failed")]
        for e in bad[:15]:
            why = "; ".join(e.get("uncacheable") or []) or f"exit {e.get('exit')}"
            print(f"  {e['result']}: {e.get('rule')} {' '.join(e['outs'][:1])} | {why[:300]}")
        if len(bad) > 15:
            print(f"  ... {len(bad) - 15} more")
    elif cmd == "count":
        print(sum(1 for e in entries(argv[2]) if e["result"] == argv[3]))
    elif cmd == "outs":
        want = argv[3] if len(argv) > 3 else None
        for e in entries(argv[2]):
            if want is None or e["result"] == want:
                for o in e["outs"]:
                    print(o)
    elif cmd == "reasons":
        c = collections.Counter()
        for e in entries(argv[2]):
            for r in e.get("uncacheable") or []:
                c[reason_key(r)] += 1
            if e["result"] == "failed":
                c[f"failed: rule {e.get('rule')} exit {e.get('exit')}"] += 1
        for r, n in c.most_common():
            print(f"{r}\t{n}")
    elif cmd == "coverage":
        sys.stdout.write(coverage(entries(argv[2]), argv[3] if len(argv) > 3 else ""))
    elif cmd == "hash":
        d, lst = argv[2], argv[3]
        with open(lst) as f:
            paths = sorted({l.strip() for l in f if l.strip()})
        for p in paths:
            full = os.path.join(d, p)
            if os.path.isfile(full):
                h = hashlib.sha256()
                with open(full, "rb") as g:
                    for chunk in iter(lambda: g.read(1 << 20), b""):
                        h.update(chunk)
                print(f"{h.hexdigest()}  {p}")
            else:
                print(f"MISSING  {p}")
    elif cmd == "diff":
        def load(p):
            with open(p) as f:
                return dict(reversed(l.rstrip("\n").split("  ", 1)) for l in f if l.strip())
        a, b = load(argv[2]), load(argv[3])
        excl = set()
        if len(argv) > 4 and os.path.exists(argv[4]):
            with open(argv[4]) as f:
                excl = {l.strip() for l in f}
        for p in sorted(set(a) | set(b)):
            if p not in excl and a.get(p) != b.get(p):
                print(p)
    elif cmd == "deps":
        d, header = argv[2], os.path.realpath(argv[3])
        target = None
        for line in sys.stdin:
            if not line.startswith(" ") and ": #deps" in line:
                target = line.split(": #deps", 1)[0]
            elif line.strip() and target is not None:
                if os.path.realpath(os.path.join(d, line.strip())) == header:
                    print(target)
                    target = None  # print once
    elif cmd == "noinput":
        target, inputs, section = None, 0, None

        def flush():
            if target is not None and section is not None and inputs == 0:
                print(target)

        for line in sys.stdin:
            if not line.startswith(" ") and line.rstrip().endswith(":"):
                flush()
                target, inputs, section = line.rstrip()[:-1], 0, None
            elif line.startswith("  input: "):
                section = "input"
            elif line.startswith("  ") and not line.startswith("    "):
                section = section and "other"  # outputs:, validations:
            elif section == "input" and line.strip() and not line.strip().startswith("||"):
                inputs += 1
        flush()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
