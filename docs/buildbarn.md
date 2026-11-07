# Buildbarn cache (M6 shared cache)

M6 uses a single [bb-storage](https://github.com/buildbarn/bb-storage) node as its
shared cache. It speaks the Remote Execution API (REAPI v2) over gRPC and provides
a Content Addressable Storage (CAS) and an Action Cache (AC). It does not do remote
execution: `Execute` is denied.

Deployment files are in [`deploy/buildbarn/`](../deploy/buildbarn/).

## Current deployment

Placeholders: `<cache-host>` is the cache machine's LAN address or hostname, `<install-dir>`
is where `deploy/buildbarn/` is installed on it, and `<build-vm>` is the build machine that uses
the cache. The real values are kept out of the repo.

| | |
|---|---|
| Host | `<cache-host>` (LAN) |
| Endpoint | `grpc://<cache-host>:8980` (plaintext, no auth) |
| Metrics | `http://<cache-host>:9980/metrics` (Prometheus) |
| Install dir | `<install-dir>` on a local NVMe (~916 GB) |
| Image | `ghcr.io/buildbarn/bb-storage:20261023T030055Z-a00415f` |
| Digest functions | SHA256 (use this), plus BLAKE3, SHA1, SHA512, and others |
| Max gRPC message | 16 MiB (larger blobs go through ByteStream) |

The cache is LAN-only on purpose, so it has no TLS or auth. Revisit this before it
is exposed outside the home network.

At setup (2026-11-07) the host was on WiFi with a DHCP address. It is moving to
wired ethernet. Once it has, update the endpoint above if the address changed, and
reserve that address on the router.

## Why this image tag

The next bb-storage release (`20261102T091443Z-ca3d8b4`) switches the CAS to
content-defined chunking. That changes the config schema
(`contentAddressableStorageServer` / `chunkStorage`). It landed upstream on
2026-11-06, so for now we stay on the last release before it. The config here
matches bb-deployments commit `84673f4`.

## Storage layout and sizing

Both stores are bb-storage `local` backends on files (`blocksOnBlockDevice`).
They behave as ring buffers: when a store is full, the oldest blocks are evicted
and their objects are dropped.

| Store | Blocks | Key-location map | Path |
|---|---|---|---|
| CAS | 640 GiB | 4 GiB | `storage-cas/` |
| AC | 16 GiB | 1 GiB | `storage-ac/` |

Altogether that is about 661 GiB. `setup.sh` preallocates the files with
`fallocate`, so the cache's space is reserved up front. The disk then had about
209 GB left for other uses.

Sizing rationale (rough estimates, not measured):

- **CAS key map.** Each entry is about 66 bytes. If AOSP outputs average 64 KiB,
  640 GiB holds about 10M objects, which is about 0.7 GB of entries. 4 GiB keeps
  the hash table load factor low.
- **AC.** Entries are small (around 1 KiB). 16 GiB is far more than AOSP needs,
  which is a few million actions at most.

The AC backend is wrapped in `completenessChecking`. A `GetActionResult` only
returns a hit if all of its outputs are still in the CAS. This means clients never
get results that point at evicted blobs.

## Persistence and restarts

- `persistent_state/` stores the block and epoch metadata. A new epoch is written
  at most every 300 s.
- A graceful stop or reboot (SIGTERM) keeps everything. This was tested: an AC
  entry was still there after `docker restart`.
- After a hard power cut, writes from the last 5 minutes or so may be lost. Clients
  then see cache misses for that data, not corrupt results.
- The container has `restart: unless-stopped`, and `docker.service` is enabled. It
  comes back on boot unless someone ran `docker compose down` / `stop`.

## Operations

```sh
cd <install-dir>                     # or deploy/buildbarn in a checkout
./setup.sh                           # first install only
docker compose up -d                 # start / recreate after editing docker-compose.yml
docker compose restart               # pick up config/storage.jsonnet changes
docker compose logs -f
docker compose down                  # stop; stays stopped across reboots
```

Wipe the cache (for example after a sizing change, which needs it):

```sh
docker compose down
sudo rm -rf storage-cas storage-ac   # files are root-owned (created by the container)
./setup.sh
```

To change the sizes, edit `sizeBytes` in `config/storage.jsonnet`, then wipe. The
block files cannot be resized in place.

## Verifying (round-trip client)

`deploy/buildbarn/rtclient` is a small Go REAPI client. It checks:

1. `GetCapabilities`
2. `FindMissingBlobs`, then `BatchUpdateBlobs`, then `BatchReadBlobs` on a 4 KiB blob
3. ByteStream `Write` and `Read` on a 64 MiB blob
4. `UpdateActionResult` and `GetActionResult` on a synthetic action

It needs Go ≥ 1.26 (grpc 1.85). The cache host's system Go is older, so build it in a
container:

```sh
cd deploy/buildbarn/rtclient
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/go \
  -e CGO_ENABLED=0 -v $PWD:/src -w /src golang:1.26 go build -o rt .
./rt <cache-host>:8980
```

Result on 2026-11-07, run against the LAN IP from the cache host itself:

```
capabilities: digest=[BLAKE3 GITSHA1 MD5 SHA1 SHA256 SHA256TREE SHA384 SHA512] ac_update=update_enabled:true exec=<nil>
FindMissing before upload: 1
BatchRead 4KiB match: true
ByteStream 64MiB committed=67108864 match=true up=280.768808ms down=354.65641ms
AC round trip outputs: 2 true
```

This has not been run from the build VM (`<build-vm>`) yet. The client goes through the host's LAN
interface but stays on the same machine. The build VM should run the same client against
the same endpoint before M6 starts relying on the cache.

## Not done / open

- TLS and auth: not needed while the cache is LAN-only (decided 2026-11-07).
- Wired ethernet and a fixed IP for the cache host are pending.
- No dashboards yet. Prometheus metrics are exposed on `:9980` if wanted.
