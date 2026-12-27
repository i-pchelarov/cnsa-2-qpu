# cnsa-2-qpu

Local shallow fork of [uuidna/qpu](https://github.com/uuidna/qpu/commit/1b2f8bbe5ad5a5f92dda9d1f81f746bb6e906ce3) on branch private/cnsa-2-qpu. No remote is configured. The original README describes upstream.

Start with the [standalone package](packages/ml-kem/README.md). Its dist directory is ready for local use. The main application still uses its own dependencies. In this workspace a local node_modules symlink points at the PoC's existing tmp/node_modules for parent regression tests only. It is ignored by Git.
