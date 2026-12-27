# How UUIDNA implements the six algorithms

The standalone package uses local TypeScript implementations of standardized algorithms. The private fork extracted these from UUIDNA QPU revision [1b2f8bb](https://github.com/uuidna/qpu/tree/1b2f8bbe5ad5a5f92dda9d1f81f746bb6e906ce3). The code examined provides no evidence for a new cryptographic construction or a special quantum algebra.

## Does it use arithmetic modulo 7 or modulo 9?

**No.** Neither UUIDNA nor Noble uses the additive cyclic group of integers modulo 7 or modulo 9 as the coefficient arithmetic for ML-KEM or ML-DSA. A group order, a coefficient modulus, a polynomial modulus, an array dimension and a loop count describe different things.

| Property | ML-KEM-1024 | ML-DSA-87 |
|---|---:|---:|
| Integer coefficient modulus q | 3,329 | 8,380,417 |
| Polynomial modulus | X^256 + 1 | X^256 + 1 |
| Coefficients in a polynomial | 256 | 256 |
| Matrix dimensions | 4 × 4 | 8 × 7 |
| NTT stages | 7 | 8 |
| Transformed multiplication | 128 pairs | 256 scalar positions |

Both use the polynomial ring (Z/qZ)[X]/(X^256 + 1). In ordinary language, coefficients wrap modulo q, while the polynomial relation replaces X^256 by −1. This is **negacyclic** multiplication. A term X^255 multiplied by X becomes −1. The word “cyclic” in a discussion of convolution does not imply a coefficient modulus of 7 or 9.

Where those numbers actually appear in the code

- [ML-KEM](src/ml-kem.ts#L23) uses seven-bit index reversal and seven transform stages. The public matrix is 4 × 4 for the 1024 parameter set.
- [ML-DSA-87](src/ml-dsa.ts#L213) has seven columns. In the generic sampler, [b < 9](src/ml-dsa.ts#L88) tests whether to accept a candidate for another parameter setting. A comparison is not modular reduction. ML-DSA-87 selects the eta = 2 branch instead.
- The wider QPU repository includes program addressing, symbolic material and other mathematical models. The conclusion above concerns the executable cryptographic routines. It does not claim that no other QPU program uses those groups.

## Provenance and execution

[Upstream change #156](https://github.com/uuidna/qpu/commit/a7b0fea7412b2e12dda0d9426730f705e78b29a7) removes direct imports of Noble's ML-KEM and ML-DSA implementations and adds local code. The author describes working from the standards. This confirms a change in dependencies. It cannot establish independent authorship of every routine or exclude prior code influence.

The [standalone exports](src/cnsa.ts) use ordinary CPU arithmetic, typed arrays, and platform randomness via [crypto.getRandomValues](src/bytes.ts). The [upstream PQC adapter](../../src/quantum/uuid/programs/4/3/a/3/9/a/e/6/index.ts) has a separate nativeScheme selector. It can choose Node crypto after a seeded key comparison. The [benchmark](benchmark/run.mjs) imports the standalone implementation directly and explicitly invokes Node crypto for the other side. The two paths are distinct.

## ML-KEM-1024

The organizing idea in [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) is a matrix whose entries are polynomials. Each entry has 256 coefficients modulo 3329, with polynomial arithmetic modulo X^256 + 1. In [ml-kem.ts](src/ml-kem.ts) the 4 by 4 matrix comprises 16 Int32Array objects of length 256. The public key includes a seed from which the matrix can be regenerated.

- **Representation.** The scheme factory supplies the dimensions, noise and compression parameters. The same code serves all three ML-KEM sizes.
- **Matrix generation.** The matrix function passes a seed and column and row indices to sampleNtt. SHAKE128 supplies bytes for rejection sampling. Entries are already in number-theoretic transform (NTT) representation.
- **Multiplication.** The NTT is a modular analogue of a Fourier transform. In ML-KEM each transformed polynomial comprises 128 pairs. The mulAdd routine multiplies matching pairs and adds the result directly into the destination polynomial. The matrix loop calls this routine for each row and vector component. Encryption reads the indices in reverse order to use the transpose without copying it.
- **Implementation choices.** Iterative transforms, cached factors generated on first use, explicit loops, modular reduction and packed byte encodings replace the need for a general linear algebra package. The transform and multiplication rules themselves are specified in FIPS 203, algorithms 9–12.
- **Layers.** pkeKeygen, pkeEncrypt and pkeDecrypt implement the internal public-key encryption operations. The public keygen, encapsulate and decapsulate methods implement the KEM around them. SHA-3 and SHAKE come from [fips202.ts](src/fips202.ts).

## Comparison with @noble/post-quantum

The historical dependency removed from the core in change #156 was 0.7.1. This comparison uses **0.8.0**, the version pinned in the fork's [classical adapter](../../adapters/classical/package.json). The reviewed npm archive matched the [lockfile](../../pnpm-lock.yaml) integrity value. The comparison follows the executable scheme files, including their specialized transform routines. The presence of a generic helper in the repository does not establish that a given scheme calls it.

| Aspect | UUIDNA standalone | Noble 0.8.0 |
|---|---|---|
| Mathematical specification | FIPS 203 and FIPS 204 | Same specifications and parameter sets |
| ML-KEM polynomial storage | One Int32Array per polynomial, nested arrays for vectors and matrices | Int32Array work buffers with offsets and separate typed factor tables |
| ML-KEM transform | Local ntt and invNtt, factors cached on first use, ordinary modular arithmetic | Dedicated nttForward and nttInverse, precomputed factors including Montgomery representations |
| ML-KEM polynomial products | mulAdd combines pair multiplication and accumulation into a destination | Base-case multiply-accumulate routines, with selected products precomputed and some reductions deferred |
| ML-KEM matrix use | matrix expands the complete public matrix per operation. Swapped indexing accesses its transpose | Ordinary operations sample individual entries into scratch storage. The optional prepare API can retain a decoded public key and expanded matrix for reuse |
| ML-DSA matrix use | expandA constructs nested arrays. matVec combines pointwise products with row reductions | Dedicated polynomial expansion and indexed buffers. The signing path lays out entries in a flat array with explicit offsets |
| ML-DSA transform | Separate forward, inverse and pointwise functions | Separate forward, inverse and multiplication routines using destination buffers |
| SHA-3 and SHAKE | Local [Keccak code](src/fips202.ts) | Uses @noble/hashes primitives including keccakP |
| External interface | Direct ESM and typed Node exports. Deterministic ML-DSA tests use deterministic: true | Scheme exports. Deterministic ML-DSA tests use extraEntropy: false |

Inspect the versioned Noble sources for [ML-KEM](https://unpkg.com/@noble/post-quantum@0.8.0/src/ml-kem.ts) and [ML-DSA](https://unpkg.com/@noble/post-quantum@0.8.0/src/ml-dsa.ts). The data layouts differ while the standardized byte encodings agree in the checks below. These observations do not rank performance. The private latency suite measures Node crypto versus UUIDNA, with no Noble timings.

## Other algorithms

| Source | Structure |
|---|---|
| [ML-DSA-87](src/ml-dsa.ts) | [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) also uses polynomial matrices. The matrix is 8 by 7 with 256 coefficients per polynomial modulo 8380417. Its full NTT permits 256 scalar pointwise products. The matVec function reduces each row into a polynomial. Signing and verification have their own sampling, rounding, hints and encodings. |
| [SHA-384 and SHA-512](src/hashes.ts) | Shared SHA-512 compression using pairs of 32-bit halves for each 64-bit word. Distinct initial states and output lengths. Both offer streaming APIs. |
| [AES-256-GCM](src/aes.ts) | AES uses byte-oriented finite-field operations and a generated substitution table. Counter mode encrypts, while GHASH authenticates over a separate binary field. No lattice NTT is involved. |
| [LMS and HSS](src/lms.ts) | One-time hash signatures are authenticated by Merkle trees. HSS links multiple trees. Signing state belongs to the caller. See the [usage guide](CNSA.md) before signing. |

The tests check outputs and interoperability. They cannot establish provenance, constant-time behavior, security certification or the cause of the benchmark performance gap.

The comparison with Noble's post-quantum package is direct for the two lattice schemes. Other packages in the Noble family cover [hashes](https://github.com/paulmillr/noble-hashes) and [symmetric ciphers](https://github.com/paulmillr/noble-ciphers). Those packages were not used as test references here. Noble's SLH-DSA is a different signature scheme from stateful LMS/HSS. No LMS interoperability claim follows from SLH-DSA support.

## Does the fork conform to QPU?

There are three separate questions.

| Question | Evidence and limits |
|---|---|
| Does the standalone API retain QPU computation? | Yes for the extracted byte-oriented operations. The fork's PQC dispatcher imports and re-exports the extracted ML-KEM implementation. The parent hash module imports shared byte and Keccak primitives. |
| Is the standalone module a complete QPU deployment? | No. It omits MCP routing, UUID program discovery, receipts, native backend selection and Lean infrastructure. The Node export executes the portable implementation. It does not automatically invoke Node crypto. |
| Do the results establish compliance or formal verification? | The NIST cases and cross-implementation checks are functional evidence. They do not establish validation, certification, side-channel properties or a formal equivalence proof linking TypeScript execution to Lean theorems. |

### Interoperability evidence

The fork's [classical adapter tests](../../adapters/classical/index.test.ts) compare the parent implementations. For this review a separate [standalone comparison](../../adapters/classical/standalone.mjs) checked the built package against Noble 0.8.0 using four fixed test inputs per scheme. All four passed for each scheme.

- ML-KEM-1024 produced identical encoded keys, ciphertexts and shared secrets with matched test inputs. Both implementations decapsulated the other's ciphertext.
- ML-DSA-87 produced identical encoded keys and deterministic signatures. Both implementations verified the other's signature.
- The [package tests](test/cnsa.mjs) also cover SHA-384, SHA-512, AES-256-GCM, ML-DSA-87 and LMS independently of Noble. Across the six requested algorithms the recorded NIST coverage is 94 cases including 80 ML-KEM-1024 cases. HSS RFC 8554 case 1 is separate.

To repeat the optional comparison with the adapter dependencies installed, run `node adapters/classical/standalone.mjs` from the fork root. This check is outside the runtime package. The fixed seeds and deterministic options are test inputs only.

### Architectural contributions and remaining gaps

**UUIDNA upstream** implemented the standard computations locally, integrated them into its dispatcher and retained a separate comparison adapter. **The private fork** isolated the byte APIs, removed the filesystem dependency from the standalone import graph, added typed package entry points, and supplied offline tests and latency measurements. **NIST and the scheme designers** define the algebra and interoperable formats. No new group operation, matrix algebra or quantum execution method was identified.

The separation is strongest for ML-KEM. ML-DSA, AES, LMS and parts of SHA-2 still have parallel source in the parent and standalone package. They can drift after upstream updates. Repeat the fixture and cross-implementation checks when updating either side. Narrow subpaths such as /ml-kem keep KEM-only consumers independent of the full suite. LMS signing also requires durable one-time index management by the caller. The package does not provide it.
