# Private UUIDNA CNSA 2.0 algorithm package

See [Node exports and the six algorithm examples](CNSA.md) for hashes, AES-GCM, KEM, ML-DSA and LMS/HSS.

This local adaptation of [UUIDNA QPU](https://github.com/uuidna/qpu/tree/1b2f8bbe5ad5a5f92dda9d1f81f746bb6e906ce3) by Tsvetan Rouschev is for private research. Retain the [upstream license](LICENSE). No publication or distribution is intended.

## Use

The built ES modules and TypeScript declarations are in dist. No runtime npm package, Node built-in, filesystem, HTTP client, MCP server or WASM loader is required. Fresh randomness comes from the platform's crypto.getRandomValues. Use a modern browser or Node with global Web Crypto.

From a local consumer run `npm install --offline --ignore-scripts /absolute/path/to/cnsa-2-qpu/packages/ml-kem`. The root and /node include the complete suite. The /fips203 and /ml-kem entry points keep the KEM-only API.

```ts
import { ML_KEM_1024 as kem } from '@cnsa-2-qpu/ml-kem/fips203'

const receiver = kem.keygen()
const sent = kem.encapsulate(receiver.publicKey)
const recovered = kem.decapsulate(sent.cipherText, receiver.secretKey)
// recovered and sent.sharedSecret are the two participants' local secrets.
```

For browser use, serve the entire dist directory from localhost. In a module script replace the import path with `./dist/index.js`. Preserve the sibling files. The browser only needs the public key for encapsulation. Exchange the public key and ciphertext, keeping the secret key and shared secrets local. This example omits authentication and key confirmation.

| Export | Public key bytes | Secret key bytes | Ciphertext bytes |
|---|---:|---:|---:|
| ML_KEM_512 | 800 | 1632 | 768 |
| ML_KEM_768 | 1184 | 2400 | 1088 |
| ML_KEM_1024 | 1568 | 3168 | 1568 |

All values are Uint8Array. Shared secrets are 32 bytes. ML_KEM maps standard names such as ML-KEM-768 to the same objects. Each exposes lengths, checkPublicKey and checkSecretKey. Use the optional 64-byte keygen seed and 32-byte encapsulation input only for deterministic tests. KeyPair, KemScheme and KemLengths are exported types.

## Rebuild and verify

Run in packages/ml-kem with Node 26 and TypeScript 5.7.2 on PATH.

- `npm test` rebuilds JavaScript and declarations, verifies fixture hashes, runs 240 public ACVP cases, round trips and length checks, then revokes filesystem access after import for a second offline round trip per set.
- `node test/tables.mjs` compares the six sponge parameters with the fork's original table.
- `sh test/consumer.sh` packs locally, installs offline into a temporary directory, compiles a strict TypeScript consumer and runs it.
- `npm run build` emits ESM and declarations only.

Fixtures are the unmodified internalProjection.json files for [key generation](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-keyGen-FIPS203) and [encapsulation and decapsulation](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-encapDecap-FIPS203). Each parameter set has 25 key generation, 25 encapsulation, 10 decapsulation and 20 key validation cases. These functional checks do not establish certification or side-channel resistance.

## Source boundaries

The fork moves the original PQC module's ML-KEM block into src/ml-kem.ts. The old dispatcher re-exports it and retains runtime selection, hex parsing, X-Wing and the other schemes. The original hash module imports the extracted byte operations, Keccak permutation and shared one-shot hashes. Streaming APIs remain with the parent. Only the required diagnostics and sponge records are copied. The parent application's dependencies are separate from this package.

## Standalone latency suite

From this package directory, use Node 26 with the included dist files. The suite also ships in the private npm archive. No dashboard, network, install, build or GC flags are needed.

```sh
npm run benchmark
node benchmark/run.mjs --output latency.log
node benchmark/run.mjs --json --output latency.json
node benchmark/run.mjs --rounds 2
node test/benchmark.mjs
```

By default the CLI prints a side-by-side text report to stdout. Use `--json` for raw samples, histogram counts, fixture IDs and runtime versions. Use `-o FILE` or `--output FILE` to create a new file relative to your working directory. Existing files are protected. To append text runs, use `node benchmark/run.mjs >> history.log`. From a consumer project run `node node_modules/@cnsa-2-qpu/ml-kem/benchmark/run.mjs`.

The suite compares Node crypto with the built UUIDNA implementation. It reuses 80 pinned NIST ML-KEM-1024 cases and 20 saved local test pairs. The supplemental fixture contains public test secrets. Never use these keys outside tests. Setup verifies vectors and key rejection before timing. Five intentionally invalid public keys and five invalid private keys leave 95 eligible fixtures for each operation. Key generation, import and fixture I/O are excluded. Both implementations encapsulate using fresh randomness and decapsulate the same saved ciphertexts.

Each series warms up for 200 calls. Execution order alternates by case and pass. The default 20 passes yield 1,900 individual timings per implementation per operation. Set `--rounds` to 1–1000. Times are microseconds measured with process.hrtime.bigint. Reports show arithmetic mean, nearest-rank p95 and p99 and shared power-of-two histogram bins. JSON bin keys are exclusive upper bounds. The standalone runner measures latency only. Its Node imports and fixtures stay outside the browser library's import graph.

See [implementation and provenance](IMPLEMENTATION.md) for matrix representation, arithmetic and upstream history.
