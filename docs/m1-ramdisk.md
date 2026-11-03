# RAM-disk replay test (M1+)

This test measures how fast a full-droid replay can go when the store and `out/` have no disk waits. It is an upper bound for any SSD, not a measurement of one, because the source tree stays on the HDD pool. The results (runs R and R2: 801 s and 722 s, against 1,432 s for K on HDD) are in [m1.md](m1.md#ram-disk-best-case-m1-runs-r-and-r2).

The setup takes about 93 minutes cold, against a 13-minute replay, and tmpfs doesn't survive a reboot. So this is a measurement rig, not a way to run builds.

## Requirements

- **RAM.** The VM needs about 170 GB at least; R and R2 ran on 192 GiB.
  - tmpfs used about 110.6 GB.
  - MemAvailable fell as low as 55 GB, and Ninja's droid graph alone is about 21 GB of that.
  - The image's free space fell as low as 15.8 GB of 130 GB.
- **Filesystem.** The image must be XFS with `reflink=1`. Plain tmpfs can't do FICLONE, so every hit would become a full copy.
- **A finished WORK on disk** (here `/srv/rfs/work`), the same as `coverage.sh RECORD=0` needs: the store, `steps/`, `keep.tar`, `keep.list`, `coverage.md`, `all-outs.list` and `results.json`.

## 1. tmpfs, image, loop mount

```sh
sudo -n mkdir -p /mnt/rfs-ram /mnt/rfs-ramfs
sudo -n mount -t tmpfs -o size=135G,mode=0755 tmpfs /mnt/rfs-ram
sudo -n truncate -s 130G /mnt/rfs-ram/xfs.img
sudo -n /usr/sbin/mkfs.xfs -q -m reflink=1 /mnt/rfs-ram/xfs.img
# discard: deleting files in the image gives pages back to the tmpfs
sudo -n mount -o loop,noatime,discard /mnt/rfs-ram/xfs.img /mnt/rfs-ramfs
sudo -n chown "$USER:$USER" /mnt/rfs-ramfs
mkdir -p /mnt/rfs-ramfs/work/store/log /mnt/rfs-ramfs/out
```

Don't use `/dev/shm`. Its default size is half of RAM, which is too small.

## 2. The image's out/: everything except declared outputs

Ninja and coverage.sh need the Soong and Ninja files in `out/`, but not the outputs, because the clean step removes those anyway. The declared outputs are listed in `out/.rfs-all-outs.list`.

```sh
cd ~/aosp/out
find . -mindepth 1 -printf '%P\n' | sed 's|^|out/|' | sort > ~/rfs-m1/ram-out-all.list
sort -u .rfs-all-outs.list > ~/rfs-m1/ram-out-decl.list
comm -23 ~/rfs-m1/ram-out-all.list ~/rfs-m1/ram-out-decl.list | sed 's|^out/||' > ~/rfs-m1/ram-out-keep.list
# posix format keeps sub-second mtimes (Ninja compares them)
tar --format=posix --no-recursion -C ~/aosp/out -cf - -T ~/rfs-m1/ram-out-keep.list \
  | tar --format=posix -C /mnt/rfs-ramfs/out -xf -
```

On full droid there were 702,502 entries, of which 359,005 were declared outputs and 343,529 were copied.

## 3. Slim store and steps

Copy only what a replay reads. Leave out `hashcache/` (the old per-file cache: 8.8 GB on disk for 137 MB of data, and only a fallback once `hashindex` is filled), `hashindex.old` and the old `log/`. A missing cache entry only causes a rehash, never a different result.

```sh
SRC=/srv/rfs/work W2=/mnt/rfs-ramfs/work
cp -a --sparse=always $SRC/store/hashindex $W2/store/
cp -a $SRC/steps $SRC/coverage.md $SRC/keep.tar $SRC/keep.list $SRC/all-outs.list $SRC/results.json $W2/
mkdir -p $W2/store/ac $W2/store/cas
(cd $SRC/store/ac && ls) | xargs -P 16 -I{} cp -a $SRC/store/ac/{} $W2/store/ac/
(cd $SRC/store/cas && ls) | xargs -P 16 -I{} cp -a $SRC/store/cas/{} $W2/store/cas/
```

Times on full droid, starting cold:

| step | time | image used after |
|---|---:|---:|
| listing `out/` | about 9 min | - |
| `out/` tar | 1,195 s | 21 GB |
| ac + steps + hashindex | 1,048 s | 32 GB |
| cas | 2,804 s | 114 GB |

## 4. Mount the image's out/ over the real one

```sh
sudo -n mount --bind /mnt/rfs-ramfs/out ~/aosp/out
```

`OUT_DIR` stays `out`, so commands, and therefore record keys, still match. Using another out dir would change key0 and every action would miss. The real `out/` stays intact underneath; on the build VM it can still be reached at `/srv/rfs/aosp/out`.

## 5. One-edge test (do this before the full run)

```sh
cd ~/aosp
O=out/soong/.intermediates/external/dng_sdk/libdng_sdk/linux_glibc_x86_64_static/obj/external/dng_sdk/source/dng_lossless_jpeg_shared.o
NINJA=~/replayfs-m2/third_party/ninja/out/ninja
env -i PATH=$PWD/prebuilts/build-tools/path/linux-x86:$PWD/prebuilts/build-tools/linux-x86/bin:/usr/bin:/bin OUT_DIR=out \
  $NINJA -f out/combined-aosp_cf_x86_64_phone.ninja -t commands -s $O > /tmp/cmd.txt
[ -s /tmp/cmd.txt ] || { echo "empty command"; exit 1; }
JDK=$PWD/prebuilts/jdk/jdk21/linux-x86
ENVV=(PATH=$PWD/prebuilts/build-tools/path/linux-x86:$PWD/prebuilts/build-tools/linux-x86/bin:$JDK/bin:/usr/bin:/bin
      LANG=C.UTF-8 TZ=UTC OUT_DIR=out JAVA_HOME=$JDK TARGET_PRODUCT=aosp_cf_x86_64_phone
      TARGET_BUILD_VARIANT=userdebug PYTHONDONTWRITEBYTECODE=1
      RFS_STORE=/mnt/rfs-ramfs/work/store RFS_ROOT=$PWD)
rm -f $O $O.d
env -i "${ENVV[@]}" ~/replayfs-p1/target/release/rfs-exec --rule g.cc.cc --out $O --depfile $O.d -- /bin/sh -c "$(cat /tmp/cmd.txt)"
tail -1 /mnt/rfs-ramfs/work/store/log/exec.jsonl   # "result":"hit"
sha256sum $O /srv/rfs/aosp/$O                      # same digest
/usr/sbin/xfs_io -r -c 'fiemap -v' $O              # flags 0x2001: reflinked
/usr/sbin/xfs_io -r -c 'fiemap -v' $O.d            # flags 0x1: byte copy
```

To pass, the result must be `hit`, both sha256 digests must match, the `.o` must be shared and the `.d` not. Check that `cmd.txt` is non-empty. Otherwise `sh -c ""` exits 0 as a miss with no output, which is easy to misread, and it leaves a junk record in the store.

## 6. Runs

Run the same command twice, with no `drop_caches` in between. The first run is cold on source metadata, and the second shows the warm number.

```sh
for RUN in p1-r p1-r2; do
  cd ~/aosp && TOP=$PWD LUNCH=aosp_cf_x86_64_phone-trunk_staging-userdebug TARGETS=droid JOBS=32 \
    SKIP_SOONG=1 RECORD=0 RUN=$RUN OUT_DIR=out WORK=/mnt/rfs-ramfs/work \
    NINJA=~/replayfs-m2/third_party/ninja/out/ninja \
    CLANG=$PWD/prebuilts/clang/host/linux-x86/clang-r574158/bin/clang \
    ~/replayfs-p1/tests/m1/coverage.sh > ~/rfs-m1/$RUN.log 2>&1 < /dev/null
  mkdir -p /srv/rfs/work/replay-$RUN && cp -a /mnt/rfs-ramfs/work/replay-$RUN/. /srv/rfs/work/replay-$RUN/
done
python3 -I ~/replayfs-p1/tests/m0/rfslog.py diff /srv/rfs/work/replay-p1-b/replay.sha /srv/rfs/work/replay-p1-r2/replay.sha
python3 -I ~/replayfs-p1/tests/m0/rfslog.py diff /srv/rfs/work/replay-p1-r/replay.sha /srv/rfs/work/replay-p1-r2/replay.sha
```

**Expected diffs.** A new mount changes `/etc/mtab`, which the userdata and openwrt image generators read. So in the first run 3 actions miss, and 7 downstream actions rerun (2 combined images, 3 Cp, 2 CpWithBash). Those images aren't reproducible, so 10 outputs differ from B. `cvd_host_package` also reruns, but its stamp isn't among the 10.

In the second run the same 10 are hits on the first run's new records. So R2 should match R exactly, and match B everywhere except those 10.

## 7. Teardown

```sh
sudo -n umount ~/aosp/out
sudo -n umount /mnt/rfs-ramfs      # the loop device detaches by itself
sudo -n umount /mnt/rfs-ram
```

Records made in the RAM store are thrown away with it, and the store on disk is never written. After teardown, check that the real `out/` is unchanged: `.ninja_log` should be untouched and the dng `.o` digest the same.

## Notes

- **Hourly DNS bursts.** martin's Home Assistant has an hourly job that causes about 40 s DNS bursts, whatever the VM is doing. Don't blame those on this test.
- **rfs-traced** is not needed; the replay uses ptrace.
- **Startup.** The source tree stays on HDD, so the first run's startup (+254 s) and the one-edge test (2 s) pay for cold metadata. The second run's +175 s startup is not yet explained.
