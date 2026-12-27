# Using the standalone UUIDNA algorithms

Version 0.2.0-private retains the package name `@cnsa-2-qpu/ml-kem`. From another local project run `npm install --offline --ignore-scripts /absolute/path/to/cnsa-2-qpu/packages/ml-kem`. For a self-contained copy use `npm pack --ignore-scripts` in the package folder and install the resulting local archive. Keep the adaptation private.

The root and `/node` resolve to the same ESM and TypeScript declarations. Node 26 can also load the synchronous ESM with `require('@cnsa-2-qpu/ml-kem/node')`. The library uses the platform's Web Crypto random generator. Node crypto is used as an independent test reference. No MCP service, filesystem access during operations or runtime npm dependencies are needed.

## API

| Algorithm | Subpath | Main exports |
|---|---|---|
| SHA-384 | /sha2 | sha384, sha384Stream |
| SHA-512 | /sha2 | sha512, sha512Stream |
| AES-256-GCM | /aes-256-gcm | aes256gcmEncrypt, aes256gcmDecrypt |
| ML-KEM-1024 | /fips203 or /ml-kem | ML_KEM_1024 |
| ML-DSA-87 | /fips204 or /ml-dsa | ML_DSA_87 |
| LMS | /hss-lms | lmsPublicKey, lmsSign, lmsVerify, LMS_TYPES, LMOTS_TYPES |

The `/cnsa` entry groups these operations with HSS wrappers and the original CNSA_CORE labels. The package root retains ML-KEM-512 and ML-KEM-768 as well. For direct browser imports serve the complete dist directory locally and use `./dist/cnsa.js` or `./dist/ml-kem.js`.

## Node example

All data arguments below are Uint8Array. Generated keys are disposable. Each operation is an independent example.

```js
import assert from 'node:assert/strict'
import {
  sha384, sha512, sha512Stream, aes256gcmEncrypt, aes256gcmDecrypt,
  ML_KEM_1024, ML_DSA_87, lmsVerify
} from '@cnsa-2-qpu/ml-kem/node'

const data = new TextEncoder().encode('Local test')
assert.equal(sha384(data).length, 48)
assert.deepEqual(sha512Stream().update(data).digest(), sha512(data))

const key = crypto.getRandomValues(new Uint8Array(32))
const iv = crypto.getRandomValues(new Uint8Array(12))
const aad = Uint8Array.of(1)
const { ciphertext, tag } = aes256gcmEncrypt(key, iv, data, aad)
const opened = aes256gcmDecrypt(key, iv, ciphertext, tag, aad)
assert.deepEqual(opened, data)

const receiver = ML_KEM_1024.keygen()
const sent = ML_KEM_1024.encapsulate(receiver.publicKey)
assert.deepEqual(ML_KEM_1024.decapsulate(sent.cipherText, receiver.secretKey), sent.sharedSecret)

const signer = ML_DSA_87.keygen()
const context = Uint8Array.of(2)
const signature = ML_DSA_87.sign(data, signer.secretKey, { context })
assert(ML_DSA_87.verify(signature, data, signer.publicKey, { context }))

// For an LMS signature and trusted public key supplied by the caller
const verifyFirmware = (pk, firmware, sig) => lmsVerify(pk, firmware, sig)
```

AES uses a 32-byte key, 12-byte IV and 16-byte tag. Use a unique IV per key. A failed authentication returns null. ML-KEM uses the upstream camel-case cipherText field. ML-DSA-87 uses a 32-byte seed, 2,592-byte public key, 4,896-byte expanded secret key and 4,627-byte signature. Both participants must use the same context. Omit explicit randomness and deterministic options outside reproducible testing.

## LMS and HSS state

LMS verification takes a single-tree public key and signature. HSS verification uses `hssVerify(publicKey, message, signature)` with the hierarchical encoding. The two formats are distinct. See [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html) and [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final).

The low-level signing APIs are for controlled tests. An LmsKey contains lmsType, otsType, a 16-byte I and seed of the selected size. `lmsSign(key, q, message)` returns signature and next. `hssSign(levels, message)` takes an array of keys with q and returns signature and next indices. Neither function persists indices. Reserve each leaf atomically and durably before signing. Never reuse a leaf for another message or child key. Handle crashes, concurrency, backups, exhaustion and tree rotation outside this library. Tree construction scales exponentially with height. The tests use small disposable trees. No hardware signer or rollback protection is provided.

## Verification and scope

Run `npm test` from this package, then `sh test/consumer.sh` for offline installation, strict NodeNext typing, Node ESM and require checks, and the standalone KEM benchmark smoke test. Use `node --permission --allow-fs-read=. test/cnsa.mjs` for just the additional algorithm checks after building. The tests revoke file reads after import.

The [fixture subset](test/vectors/cnsa.json) contains six SHA byte cases, two GCM cases, two ML-DSA signature verifications, four LMS verifications and RFC 8554 Appendix F case 1. Sources are the [NIST hash](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) and [GCM](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes) vectors and [pinned ACVP data](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). The original KEM suite covers 80 ACVP cases per parameter set. Fresh tests compare hashes, authenticated encryption and signatures with Node and exercise disposable LMS and HSS keys. The latency suite remains KEM-only.

This is a functional port of UUIDNA's CNSA_CORE at upstream revision 1b2f8bbe5ad5a5f92dda9d1f81f746bb6e906ce3. The added source derives from UUID programs 9e867068 (hashes and GCM), 43a39ae6 (ML-DSA) and fd571ce1 (LMS/HSS). The upstream XMSS routines are internal to SLH-DSA. No standalone XMSS interface is exported. Algorithm availability does not imply [CNSA 2.0](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF) compliance, FIPS validation or suitability for operational signing.
