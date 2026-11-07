// Buildbarn single-node cache for replayfs M6 (REAPI CAS + AC, no execution).
// Disk: <install-dir> on a local NVMe (~870 GB free at setup, 2026-11-07).
// Sizing: CAS 640 GiB + AC 16 GiB + KLMs ~5 GiB  => ~661 GiB, leaves ~200 GB headroom.
local GiB = 1024 * 1024 * 1024;
local MiB = 1024 * 1024;

local localStore(dir, blocksBytes, klmBytes, newBlocks) = {
  'local': {
    keyLocationMap: {
      onBlockDevice: { file: { path: dir + '/key_location_map', sizeBytes: klmBytes } },
      maximumGetAttempts: 16,
      maximumPutAttempts: 64,
    },
    oldBlocks: 8,
    currentBlocks: 24,
    newBlocks: newBlocks,
    blocksOnBlockDevice: {
      source: { file: { path: dir + '/blocks', sizeBytes: blocksBytes } },
      spareBlocks: 3,
    },
    persistent: {
      stateDirectoryPath: dir + '/persistent_state',
      minimumEpochInterval: '300s',
    },
  },
};

{
  grpcServers: [{
    listenAddresses: [':8980'],
    authenticationPolicy: { allow: {} },
  }],
  maximumMessageSizeBytes: 16 * MiB,
  global: {
    diagnosticsHttpServer: {
      httpServers: [{
        listenAddresses: [':9980'],
        authenticationPolicy: { allow: {} },
      }],
      enablePrometheus: true,
      enablePprof: false,
      enableActiveSpans: true,
    },
  },
  contentAddressableStorage: {
    backend: localStore('/storage-cas', 640 * GiB, 4 * GiB, 3),
    getAuthorizer: { allow: {} },
    putAuthorizer: { allow: {} },
    findMissingAuthorizer: { allow: {} },
  },
  actionCache: {
    backend: {
      // Only return AC entries whose outputs are still present in the CAS.
      completenessChecking: {
        backend: localStore('/storage-ac', 16 * GiB, 1 * GiB, 1),
        maximumTotalTreeSizeBytes: 64 * MiB,
      },
    },
    getAuthorizer: { allow: {} },
    putAuthorizer: { allow: {} },
  },
  executeAuthorizer: { deny: {} },
}
