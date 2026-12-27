# Verification run

2026-12-27T14:37:45.705Z · Intel(R) Core(TM) i9-9880H CPU @ 2.30GHz · Node v26.12.1

Provider selection · uuidna, openssl, noble

| Stage | Pass | Fail | Unsupported | Skipped |
|---|---:|---:|---:|---:|
| correctness | 338 | 0 | 11 | 0 |
| interoperability | 46 | 0 | 8 | 0 |
| handshake | 36 | 0 | 0 | 0 |
| performance | 26 | 0 | 4 | 0 |

Counts refer to observations. An unsupported capability is outside pass totals.

## Coverage and exceptions

- correctness · openssl · ML-KEM-1024 · deterministic encapsulation with supplied coins · UNSUPPORTED · No adapter capability
- correctness · openssl · LMS · verify · UNSUPPORTED · No adapter capability
- correctness · openssl · LMS · fresh signature and altered message · UNSUPPORTED · No adapter capability
- correctness · noble · LMS · verify · UNSUPPORTED · No adapter capability
- correctness · noble · LMS · fresh signature and altered message · UNSUPPORTED · No adapter capability
- interoperability · uuidna → openssl · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · uuidna → noble · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · openssl → uuidna · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · openssl → openssl · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · openssl → noble · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · noble → uuidna · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · noble → openssl · LMS · sign → verify · UNSUPPORTED · No adapter capability
- interoperability · noble → noble · LMS · sign → verify · UNSUPPORTED · No adapter capability
- performance · openssl · LMS · sign · UNSUPPORTED · No LMS adapter
- performance · noble · LMS · sign · UNSUPPORTED · No LMS adapter
- performance · openssl · LMS · verify · UNSUPPORTED · No LMS adapter
- performance · noble · LMS · verify · UNSUPPORTED · No LMS adapter

See correctness.json for per-fixture coverage. Node checks seeded public keys, saved decapsulation and randomized agreement. Its public API cannot supply encapsulation coins.

## Latency in microseconds

Complete awaited API calls. Ratio = UUIDNA mean / provider mean. Above 1 means the listed provider was faster. SD uses the population formula.

| Algorithm | Operation | Provider | n | Mean | Median | Min | Max | SD | p95 | p99 | Ratio |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SHA-384 | digest | uuidna | 20 | 66.14 | 64.87 | 64.24 | 89.70 | 5.44 | 66.97 | 89.70 | 1.00 |
| SHA-384 | digest | openssl | 20 | 10.30 | 9.99 | 9.07 | 15.66 | 1.56 | 12.98 | 15.66 | 6.42 |
| SHA-384 | digest | noble | 20 | 60.57 | 60.30 | 58.99 | 67.66 | 1.80 | 61.68 | 67.66 | 1.09 |
| SHA-512 | digest | uuidna | 20 | 66.81 | 65.53 | 64.54 | 78.39 | 3.31 | 73.35 | 78.39 | 1.00 |
| SHA-512 | digest | openssl | 20 | 12.50 | 10.60 | 9.15 | 34.37 | 5.62 | 18.87 | 34.37 | 5.35 |
| SHA-512 | digest | noble | 20 | 61.96 | 61.38 | 59.56 | 73.05 | 2.99 | 67.28 | 73.05 | 1.08 |
| AES-256-GCM | encrypt | uuidna | 20 | 2225.57 | 1953.16 | 1911.36 | 3125.49 | 413.06 | 3042.99 | 3125.49 | 1.00 |
| AES-256-GCM | encrypt | openssl | 20 | 40.61 | 34.03 | 25.11 | 98.58 | 18.81 | 81.33 | 98.58 | 54.80 |
| AES-256-GCM | encrypt | noble | 20 | 202.01 | 163.74 | 128.54 | 389.17 | 70.86 | 310.69 | 389.17 | 11.02 |
| AES-256-GCM | decrypt | uuidna | 20 | 2115.27 | 1947.70 | 1903.57 | 2919.26 | 325.54 | 2838.01 | 2919.26 | 1.00 |
| AES-256-GCM | decrypt | openssl | 20 | 44.95 | 37.43 | 26.12 | 85.68 | 18.79 | 82.47 | 85.68 | 47.05 |
| AES-256-GCM | decrypt | noble | 20 | 164.64 | 136.83 | 116.18 | 299.19 | 54.05 | 279.32 | 299.19 | 12.85 |
| ML-KEM-1024 | encapsulate | uuidna | 1900 | 1512.73 | 1336.64 | 1307.67 | 5840.35 | 384.50 | 2401.86 | 2576.44 | 1.00 |
| ML-KEM-1024 | encapsulate | openssl | 1900 | 91.74 | 79.55 | 71.44 | 210.71 | 26.22 | 156.57 | 172.61 | 16.49 |
| ML-KEM-1024 | encapsulate | noble | 1900 | 296.73 | 265.07 | 254.56 | 702.57 | 71.00 | 473.61 | 510.35 | 5.10 |
| ML-KEM-1024 | decapsulate | uuidna | 1900 | 1788.00 | 1536.84 | 1512.63 | 55963.19 | 1336.92 | 2788.16 | 2980.09 | 1.00 |
| ML-KEM-1024 | decapsulate | openssl | 1900 | 122.09 | 105.51 | 96.22 | 340.69 | 33.14 | 198.48 | 215.23 | 14.65 |
| ML-KEM-1024 | decapsulate | noble | 1900 | 366.68 | 320.69 | 310.59 | 4789.10 | 138.08 | 582.67 | 627.85 | 4.88 |
| ML-DSA-87 | sign | uuidna | 20 | 18978.23 | 17511.40 | 9403.55 | 45896.93 | 7933.97 | 25307.63 | 45896.93 | 1.00 |
| ML-DSA-87 | sign | openssl | 20 | 1831.03 | 1418.42 | 886.39 | 4820.23 | 1023.08 | 3726.30 | 4820.23 | 10.36 |
| ML-DSA-87 | sign | noble | 20 | 2811.10 | 2546.71 | 1657.84 | 7517.98 | 1361.15 | 4505.67 | 7517.98 | 6.75 |
| ML-DSA-87 | verify | uuidna | 20 | 7145.42 | 6585.73 | 6451.10 | 10775.18 | 1220.84 | 9882.22 | 10775.18 | 1.00 |
| ML-DSA-87 | verify | openssl | 20 | 644.89 | 619.11 | 561.23 | 979.46 | 114.67 | 973.69 | 979.46 | 11.08 |
| ML-DSA-87 | verify | noble | 20 | 1265.64 | 1222.69 | 1193.99 | 1997.54 | 171.23 | 1339.65 | 1997.54 | 5.65 |
| LMS | sign | uuidna | 20 | 61681.25 | 61198.50 | 59201.38 | 66730.71 | 1936.63 | 65981.08 | 66730.71 | 1.00 |
| LMS | verify | uuidna | 20 | 727.86 | 817.58 | 457.04 | 1000.23 | 193.95 | 984.56 | 1000.23 | 1.00 |

## Histograms

Each interval includes its lower bound. Omitted bins are empty across all providers.

### SHA-384 digest

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 8–16 | 0 | 20 | 0 |
| 32–64 | 0 | 0 | 19 |
| 64–128 | 20 | 0 | 1 |

### SHA-512 digest

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 8–16 | 0 | 17 | 0 |
| 16–32 | 0 | 2 | 0 |
| 32–64 | 0 | 1 | 18 |
| 64–128 | 20 | 0 | 2 |

### AES-256-GCM encrypt

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 16–32 | 0 | 8 | 0 |
| 32–64 | 0 | 9 | 0 |
| 64–128 | 0 | 3 | 0 |
| 128–256 | 0 | 0 | 16 |
| 256–512 | 0 | 0 | 4 |
| 1024–2048 | 12 | 0 | 0 |
| 2048–4096 | 8 | 0 | 0 |

### AES-256-GCM decrypt

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 16–32 | 0 | 5 | 0 |
| 32–64 | 0 | 10 | 0 |
| 64–128 | 0 | 5 | 5 |
| 128–256 | 0 | 0 | 13 |
| 256–512 | 0 | 0 | 2 |
| 1024–2048 | 15 | 0 | 0 |
| 2048–4096 | 5 | 0 | 0 |

### ML-KEM-1024 encapsulate

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 64–128 | 0 | 1647 | 0 |
| 128–256 | 0 | 253 | 10 |
| 256–512 | 0 | 0 | 1873 |
| 512–1024 | 0 | 0 | 17 |
| 1024–2048 | 1645 | 0 | 0 |
| 2048–4096 | 253 | 0 | 0 |
| 4096–8192 | 2 | 0 | 0 |

### ML-KEM-1024 decapsulate

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 64–128 | 0 | 1441 | 0 |
| 128–256 | 0 | 453 | 0 |
| 256–512 | 0 | 6 | 1616 |
| 512–1024 | 0 | 0 | 282 |
| 1024–2048 | 1577 | 0 | 1 |
| 2048–4096 | 320 | 0 | 0 |
| 4096–8192 | 1 | 0 | 1 |
| 8192–16384 | 1 | 0 | 0 |
| 32768–65536 | 1 | 0 | 0 |

### ML-DSA-87 sign

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 512–1024 | 0 | 4 | 0 |
| 1024–2048 | 0 | 10 | 8 |
| 2048–4096 | 0 | 5 | 9 |
| 4096–8192 | 0 | 1 | 3 |
| 8192–16384 | 10 | 0 | 0 |
| 16384–32768 | 9 | 0 | 0 |
| 32768–65536 | 1 | 0 | 0 |

### ML-DSA-87 verify

| µs | uuidna | openssl | noble |
|---|---:|---:|---:|
| 512–1024 | 0 | 20 | 0 |
| 1024–2048 | 0 | 0 | 20 |
| 4096–8192 | 16 | 0 | 0 |
| 8192–16384 | 4 | 0 | 0 |

### LMS sign

| µs | uuidna |
|---|---:|
| 32768–65536 | 18 |
| 65536–131072 | 2 |

### LMS verify

| µs | uuidna |
|---|---:|
| 256–512 | 6 |
| 512–1024 | 14 |
