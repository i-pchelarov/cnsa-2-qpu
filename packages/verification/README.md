# Verification CLI

Use the [architecture](../../ARCHITECTURE.md), [domain API](../domain/README.md) and [handshake guide](../../docs/HANDSHAKE.md) alongside this runner. The [first full run](../../docs/verification-baseline/summary.md) uses revision 21abe4d and 20 passes. The [manifest](../../docs/verification-baseline/manifest.json) records the exact runtime and provider versions.

## Quick start

Run from packages/verification. Use Node 26 with native ML-KEM, ML-DSA and TypeScript stripping. Testing used 26.12.1 and its linked OpenSSL 3.5.9. The wider upstream project declares a newer Node engine. These three sibling packages can run without the parent application's dependencies. Keep the checked-in dist directories for the domain and ML-KEM packages. Use npm ci with the local lockfile. Once installed, the tests use local data. Full verification requires Chrome and the openssl command for disposable loopback TLS. The application OpenSSL adapter uses node:crypto independently of that executable.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run verify
```

On other platforms set CHROME to the absolute path of a Chromium-compatible browser. The default executable is Google Chrome on macOS. To run without Chrome use the correctness, interoperability and performance commands individually.

```sh
npm run verify:correctness -- --provider uuidna
npm run verify:correctness -- --provider openssl --algorithm ML-KEM-1024
npm run verify:correctness -- --provider noble --algorithm SHA-384
npm run verify:interop
npm run verify:handshake -- --visible
npm run verify:performance -- --providers uuidna,openssl
npm run verify:performance -- --providers uuidna,noble
npm run verify:performance -- --algorithm AES-256-GCM --rounds 100
npm run verify:report
npm run verify:report -- --dir ../../docs/verification-baseline
```

Use `--provider` or comma-separated `--providers`. Algorithm spellings are SHA-384, SHA-512, AES-256-GCM, ML-KEM-1024, ML-DSA-87 and LMS. The handshake exercises multiple algorithms together. An algorithm filter on a combined run skips that stage. Browser identities require at least one of uuidna and noble. The selected providers also determine the server set. To regenerate the independent domain package after editing its TypeScript source use `npm run build:domain`.

## What is checked

| Provider | Hashes and AES-GCM | ML-KEM-1024 | ML-DSA-87 | LMS |
|---|---|---|---|---|
| UUIDNA | Yes | Exact and randomized | Yes | Disposable signing and verification |
| Node OpenSSL | Yes | Seeded public key, saved decapsulation and randomized agreement | Yes | Unsupported |
| Noble | Yes | Exact and randomized | Yes | Unsupported |

No adapter falls back to another implementation. UUIDNA imports the built TypeScript library. Noble uses post-quantum 0.8.0, hashes 2.5.0 and ciphers 2.1.1. Provider selection limits execution. All three adapter packages must be installed. The [registry](src/registry.ts) exposes each provider separately from deterministic test hooks. Public inputs and outputs are bytes. Private key handles own their sign or decapsulate operation.

The [fixture manifest](fixtures/manifest.json) pins the original files in the sibling ML-KEM package. Input checks run before verification. Test data contains public sample secrets and must never be used for real identities. See [vector provenance](../ml-kem/CNSA.md) and [ML-KEM fixture notes](../ml-kem/README.md).

- 25 seeded key generations, 25 encapsulations, 10 decapsulations, 20 key checks and 20 local exchanges give 100 KEM rows per provider. The Node API does not expose deterministic encapsulation coins. Its 25 encapsulation rows verify saved ciphertexts and fresh agreement, with the absent deterministic capability recorded separately.
- The other 14 NIST rows cover six hashes, two GCM inputs, two ML-DSA signature verifications and four LMS verifications. Fresh signing checks complement the reference data. The separate HSS test remains in the original package.
- Every ordered provider pair participates in digest comparison, AES decryption, key agreement and signature verification where supported. Negative cases include modified additional data, ciphertexts or messages. LMS indices are consumed before signing and never persisted. Only UUIDNA has an LMS adapter.
- The test matrix has no Java provider, dashboard UI, production credential store or formal compliance claim.

## Timing and reports

Performance always runs correctness first. Timers include the complete awaited API operation. The runner excludes fixture I/O, key generation, sender/receiver preparation, initial key import and correctness assertions. Any conversion inside the timed API still counts. Providers rotate by observation. Only latency is measured.

Each KEM direction uses 95 eligible fixtures per pass. The five invalid keys for that direction are tested separately. The default yields 1,900 samples after 200 warm-ups. Other operations use one sample per pass after 20 warm-ups, or four for LMS. Digests, encryption, decryption and signing use 1,024-byte inputs. Signature verification uses the first valid fixture per scheme. Each AES encryption uses a distinct IV within its fresh key. Each LMS signer is limited to 32 leaves. Only UUIDNA has LMS numbers. With 20 samples nearest-rank p99 is the maximum. Increase rounds for tail analysis.

A timestamped reports directory contains manifest.json, phase JSON, summary.md and execution.log. The summary and log include comparison tables and histograms. JSON holds samples in microseconds, fixture IDs, and bin counts indexed by exclusive upper edge. Ratios divide UUIDNA's mean by the other provider's mean. A ratio above one means the other provider completed the workload faster. Measurements reflect this machine and run.

The report command rebuilds the summary from the latest run or --dir after SHA-256 checks. These hashes detect changes against the manifest and are not signed attestations. Failure and zero-pass selections exit nonzero. Unsupported capabilities and skipped stages are counted separately. Reports exclude raw messages, keys and secrets. Keep the generated reports local.

### Select handshake roles

Run `node src/cli.mjs handshake --client noble --server openssl` from this package to test one direction. The client runs in Chrome (uuidna or noble) and the server runs in Node (uuidna, openssl or noble). Each omitted role uses all eligible providers. If supplied, `--providers` must include both selected roles. The manifest records explicit selections.

## GitHub Actions

[CNSA verification](../../.github/workflows/cnsa-verification.yml) runs on pull requests into main, pushes to main and manual dispatch. The Ubuntu job uses Node 26, the locked verification dependencies, Chrome and OpenSSL. It builds and tests the standalone package, checks runtime isolation, runs the verification unit tests, benchmarks standalone ML-KEM and executes all four verification phases across UUIDNA, OpenSSL and Noble.

PRs use two timed passes over the existing fixture set. Main and manual runs use 20. Latency is informational on shared runners. Failed checks fail the job. Unsupported cases remain visible in the summary. Download the cnsa-reports artifact within 14 days for the standalone measurements and verification reports. This workflow has read-only repository access and does not publish packages or deploy services.
