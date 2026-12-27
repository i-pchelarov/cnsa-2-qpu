# UUIDNA implementation review

The [full implementation review](packages/ml-kem/IMPLEMENTATION.md) covers the six algorithms, their provenance, polynomial and matrix arithmetic, Noble 0.8.0 comparisons, interoperability evidence and QPU integration.

Neither lattice scheme uses arithmetic modulo 7 or 9 for its coefficients. ML-KEM-1024 uses 3329 and ML-DSA-87 uses 8380417. Both use polynomials modulo X^256 + 1.

See also the [Node and browser API](packages/ml-kem/CNSA.md) and [private fork scope](PRIVATE-FORK.md).
