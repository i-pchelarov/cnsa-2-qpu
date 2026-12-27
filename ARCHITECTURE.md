# CNSA verification architecture

This private workspace compares implementations of SHA-384, SHA-512, AES-256-GCM, ML-KEM-1024, ML-DSA-87 and LMS. The [implementation review](IMPLEMENTATION.md) describes the source lineage. The verification system tests behavior and interoperability. It cannot certify a provider or a protocol.

## Decisions and boundaries

| Decision | Agreed scope |
|---|---|
| 1, A1 | Keep packages/ml-kem independent. Add packages/domain for reusable contracts and packages/verification for adapters, runners, fixtures and reports. |
| 2 | Expose asynchronous, algorithm-specific TypeScript interfaces. Use Uint8Array on the wire and opaque provider-owned key handles internally. Separate vector-only hooks from ordinary operations. |
| 3 | OpenSSL means Node's built-in crypto backend. Record its actual version separately from the OpenSSL command-line tool. |
| 4, B2 | Use the fork's portable UUIDNA implementation, Node crypto and pinned Noble post-quantum, hashes and ciphers packages. No Java adapter this phase. |
| 5 | Discover capabilities per operation. Never substitute providers. Record PASS, FAIL, UNSUPPORTED or SKIPPED with explicit coverage. |
| 6, 7, D1 | Exercise both peer identities with disposable ML-DSA-87 keys provisioned independently before the session over authenticated loopback TLS. |
| 8 | Automate real Chrome with a temporary profile. Support headless and visible runs. |
| 9, E3 | Measure wall-clock latency of the complete awaited common API call, including dispatch and provider work. One measurement path for all engines. Exclude preparation and key generation. No memory measurements. |
| 10, C1 | Reuse the 80 NIST ML-KEM-1024 cases, 20 saved local cases and existing independent fixtures for other algorithms. Expand coverage later. |
| 11 | Emit JSON, Markdown and stdout or log summaries with revision, versions, configuration, fixture hashes and result counts. Never persist live secrets. |
| 12 | CLI and browser test harness only. Dashboard integration belongs to a later phase. |

## High-level implementation plan

1. **Architecture and acceptance criteria.** Record the decisions here before code changes. Pin the source of each fixture and provider.
2. **Domain and adapters.** Type-check common ports, register three providers, and smoke-test each supported capability. Keep provider imports out of the domain and browser-incompatible dependencies out of the browser.
3. **Correctness and interoperability.** Run each provider alone. Record each vector's actual operation and any coverage limits. Cross-check digest equality and every supported sender/receiver pair for encryption, encapsulation and signatures. Test rejection of altered inputs. LMS state is caller-owned and disposable in these tests.
4. **Authenticated browser exchange.** Exercise real browser and Node endpoints, both identity checks, key confirmation, encrypted data and negative cases. Do not equate transport authentication with application identity.
5. **Latency.** Compare UUIDNA against OpenSSL and Noble using the same API, eligible inputs and sampling policy. Report mean, median, min, max, standard deviation, p95, p99, ratios and histograms with counts. Separate single-provider results from comparative claims.
6. **CLI, evidence and regression.** Run end to end, validate saved results, document commands, capability gaps and remaining work. Preserve the existing package and dashboard behavior.

## Data flow

    CLI / browser harness
      → verification scenarios and fixture loader
      → domain ports and capability checks
      → UUIDNA | OpenSSL | Noble
      → sanitized observations → manifest, JSON, Markdown, log

Provider-specific key imports and encoding conversions happen in adapters. Fixtures may use deterministic inputs where the adapter exposes them. Randomized calls are checked by agreement or independent verification and labeled accordingly. Invalid keys are rejection tests outside timed valid-key calls. Five invalid keys per direction leave 95 timed KEM inputs per operation. Inputs for other operations have separate counts.

## Authentication test boundary

Use [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) with a per-run loopback certificate and a test-only trust pin. Provision the browser's disposable identity through the test controller and install the peer verification keys before the exchange. No secret is served by an HTTP route. Authenticate an unambiguous transcript containing session freshness, roles, peer identities, the ephemeral ML-KEM public key and ciphertext. Verify signatures against pre-provisioned pins. Use distinct HKDF-SHA-384 outputs for role-specific HMAC-SHA-384 confirmation and AES-256-GCM data. Require confirmation before accepting data, bind records to the transcript and reject replay. The controller, browser process and test server are trusted local test infrastructure.

This is an experimental interoperability scenario over an established authenticated transport. It is not a production handshake protocol. See [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final). Use only disposable keys. No reports contain private material, shared secrets, signing seeds or session keys.

## Deferred work

Dashboard UI, additional provider families including Bouncy Castle, extended per-algorithm fixture sets, durable LMS state management, production identity provisioning and protocol assurance remain outside this phase.
