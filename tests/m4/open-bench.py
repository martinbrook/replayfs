# M4 W4 follow-up: open + read + close of files in out/ from T processes
# (W4's plain build made 79M such opens through rfsd), optionally with one
# more process writing + fsyncing a file in a loop (FSYNC=1). Usage:
#   python3 open-bench.py <dir> [files=2000] [procs=32] [seconds=5]
# Run on a real directory and under an rfsd mount; compare ops/s.
import multiprocessing as mp, os, random, sys, time
d = sys.argv[1]
n = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
th = int(sys.argv[3]) if len(sys.argv) > 3 else 32
secs = float(sys.argv[4]) if len(sys.argv) > 4 else 5
os.makedirs(d, exist_ok=True)
paths = [f"{d}/f{i}" for i in range(n)]
for p in paths:
    with open(p, "wb") as f:
        f.write(os.urandom(4096))
def work(k, q, stop):
    r = random.Random(k); c = 0
    while time.monotonic() < stop:
        fd = os.open(r.choice(paths), os.O_RDONLY); os.read(fd, 4096); os.close(fd); c += 1
    q.put(c)
def syncer(stop):
    while time.monotonic() < stop:
        with open(f"{d}/sync", "wb") as f:
            f.write(os.urandom(1 << 20)); f.flush(); os.fsync(f.fileno())
if __name__ == "__main__":
    stop = time.monotonic() + secs
    q = mp.Queue()
    ps = [mp.Process(target=work, args=(k, q, stop)) for k in range(th)]
    if os.environ.get("FSYNC") == "1":
        ps.append(mp.Process(target=syncer, args=(stop,)))
    for p in ps: p.start()
    total = sum(q.get() for _ in range(th))
    for p in ps: p.join()
    print(f"{total / secs:,.0f} open+read+close/s ({th} procs, {n} files)")
