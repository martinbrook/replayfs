# M4 W2: the per-edge file operations of Ninja + rfs-exec in out/ (create+rename
# of a depfile and an output, .ninja_lock O_TRUNC, depfile read + unlink,
# output stat), timed per edge. Usage: python3 edge-bench.py <dir> <n>.
# Run once on a real directory and once under an rfsd mount to compare.
import os, sys, time
d = sys.argv[1]; n = int(sys.argv[2])
os.makedirs(d + "/obj", exist_ok=True)
lock = d + "/.ninja_lock"
t = {}
def tm(k, f):
    a = time.perf_counter_ns(); r = f(); t[k] = t.get(k, 0) + time.perf_counter_ns() - a; return r
for i in range(n):
    dep = f"{d}/obj/f{i}.d"; out = f"{d}/obj/f{i}.o"
    # rfs-exec side: create tmp, write, rename (copied depfile + an output)
    def mk(p):
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644); os.write(fd, b"x: y\n"); os.close(fd)
        os.rename(tmp, p)
    tm("exec:create+rename", lambda: (mk(dep), mk(out)))
    # ninja side
    def lk():
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644); os.close(fd); os.stat(lock)
    tm("ninja:lock", lk)
    def rd():
        fd = os.open(dep, os.O_RDONLY); os.fstat(fd); os.read(fd, 4096); os.close(fd)
    tm("ninja:depread", rd)
    tm("ninja:unlink", lambda: os.unlink(dep))
    tm("ninja:stat", lambda: os.stat(out))
for k, v in t.items():
    print(f"{k:22s} {v / n / 1000:8.1f} us/edge")
