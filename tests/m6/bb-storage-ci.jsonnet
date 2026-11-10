// Small bb-storage for CI (tests/m6/y1-test.sh): same schema as
// deploy/buildbarn/config/storage.jsonnet, tiny stores, CAS + AC with the
// completeness check, no execution.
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
  },
};

{
  grpcServers: [{
    listenAddresses: [':8980'],
    authenticationPolicy: { allow: {} },
  }],
  maximumMessageSizeBytes: 16 * MiB,
  contentAddressableStorage: {
    backend: localStore('/storage/cas', 1024 * MiB, 16 * MiB, 3),
    getAuthorizer: { allow: {} },
    putAuthorizer: { allow: {} },
    findMissingAuthorizer: { allow: {} },
  },
  actionCache: {
    backend: {
      completenessChecking: {
        backend: localStore('/storage/ac', 64 * MiB, 4 * MiB, 1),
        maximumTotalTreeSizeBytes: 64 * MiB,
      },
    },
    getAuthorizer: { allow: {} },
    putAuthorizer: { allow: {} },
  },
  executeAuthorizer: { deny: {} },
}
