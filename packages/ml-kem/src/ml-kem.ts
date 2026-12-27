import {PROSE,proseFill,need} from './diagnostics.ts'
import {type KeyPair,randomBytes,equalBytes,concatBytes} from './bytes.ts'
import {sha3_256,sha3_512,shake128,shake256} from './fips202.ts'
export type {KeyPair}
// ML-KEM (FIPS 203), computed natively: K-PKE and the ML-KEM internal algorithms (13–18) with the §7 input checks, for the three
// parameter sets; ML-KEM-1024 is CNSA 2.0's key establishment, 512 and 768 are the same code with smaller k.

const Q = 3329, N = 256
/** The lengths a parameter set fixes, in bytes. */
export type KemLengths = { seed: 64; publicKey: number; secretKey: number; cipherText: number; sharedSecret: 32; msg: 32 }
export type KemScheme = {
  readonly name: string
  readonly lengths: KemLengths
  keygen(seed?: Uint8Array): KeyPair
  encapsulate(publicKey: Uint8Array, m?: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array }
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array
  /** FIPS 203 §7.2 modulus check: the 384k-byte prefix re-encodes to itself (every coefficient below q) and the length is exact. */
  checkPublicKey(publicKey: Uint8Array): boolean
  /** FIPS 203 §7.3 hash check: the stored H(ek) is the hash of the stored ek, and the length is exact. */
  checkSecretKey(secretKey: Uint8Array): boolean
}

/** ζ = 17 to the bit-reversed 7-bit index, and γ = ζ^(2·BitRev7(i)+1) for the base-case products; computed on first use, never copied. */
let tables: { zetas: Int32Array; gammas: Int32Array } | null = null
const powmod = (b: number, e: number) => { let r = 1; for (let x = b % Q; e > 0; e >>= 1, x = (x * x) % Q) if (e & 1) r = (r * x) % Q; return r }
const rev7 = (i: number) => { let r = 0; for (let b = 0; b < 7; b += 1) r |= ((i >> b) & 1) << (6 - b); return r }
const zetaTables = () => tables ??= {
  zetas: Int32Array.from({ length: 128 }, (_, i) => powmod(17, rev7(i))),
  gammas: Int32Array.from({ length: 128 }, (_, i) => powmod(17, 2 * rev7(i) + 1)),
}
const mod = (x: number) => ((x % Q) + Q) % Q

/** Algorithm 9: the number-theoretic transform in place. */
const ntt = (f: Int32Array): Int32Array => {
  const { zetas } = zetaTables(); let i = 1
  for (let len = 128; len >= 2; len >>= 1) for (let start = 0; start < N; start += 2 * len) {
    const z = zetas[i++]!
    for (let j = start; j < start + len; j += 1) { const t = (z * f[j + len]!) % Q; f[j + len] = mod(f[j]! - t); f[j] = (f[j]! + t) % Q }
  }
  return f
}
/** Algorithm 10: the inverse transform in place, scaled by 128⁻¹ = 3303. */
const invNtt = (f: Int32Array): Int32Array => {
  const { zetas } = zetaTables(); let i = 127
  for (let len = 2; len <= 128; len <<= 1) for (let start = 0; start < N; start += 2 * len) {
    const z = zetas[i--]!
    for (let j = start; j < start + len; j += 1) { const t = f[j]!; f[j] = (t + f[j + len]!) % Q; f[j + len] = (z * mod(f[j + len]! - t)) % Q }
  }
  for (let j = 0; j < N; j += 1) f[j] = (f[j]! * 3303) % Q
  return f
}
/** Algorithms 11–12: the product of two transformed polynomials, added into acc. */
const mulAdd = (acc: Int32Array, f: Int32Array, g: Int32Array): void => {
  const { gammas } = zetaTables()
  for (let i = 0; i < 128; i += 1) {
    const a0 = f[2 * i]!, a1 = f[2 * i + 1]!, b0 = g[2 * i]!, b1 = g[2 * i + 1]!
    acc[2 * i] = (acc[2 * i]! + a0 * b0 + ((a1 * b1) % Q) * gammas[i]!) % Q
    acc[2 * i + 1] = (acc[2 * i + 1]! + a0 * b1 + a1 * b0) % Q
  }
}
/** Algorithms 5–6: d-bit little-endian packing of 256 coefficients (d = 12 decodes mod q). */
const encode = (f: Int32Array, d: number): Uint8Array => {
  const out = new Uint8Array(32 * d); let acc = 0, bits = 0, o = 0
  for (let i = 0; i < N; i += 1) { acc |= f[i]! << bits; bits += d; while (bits >= 8) { out[o++] = acc & 0xff; acc >>>= 8; bits -= 8 } }
  return out
}
const decode = (b: Uint8Array, d: number): Int32Array => {
  const f = new Int32Array(N), m = (1 << d) - 1; let acc = 0, bits = 0, o = 0
  for (let i = 0; i < N; i += 1) { while (bits < d) { acc |= b[o++]! << bits; bits += 8 } f[i] = acc & m; acc >>>= d; bits -= d; if (d === 12) f[i] = f[i]! % Q }
  return f
}
/** §4.2.1: Compress_d(x) = ⌈(2^d/q)·x⌋ mod 2^d and Decompress_d(y) = ⌈(q/2^d)·y⌋, rounding halves up, in integers. */
const compress = (f: Int32Array, d: number): Int32Array => f.map((x) => Math.floor(((x << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1))
const decompress = (f: Int32Array, d: number): Int32Array => f.map((y) => (Q * y + (1 << (d - 1))) >> d)
/** Algorithm 7: a uniform transformed polynomial by rejection from SHAKE128(ρ‖j‖i). */
const sampleNtt = (seed: Uint8Array): Int32Array => {
  const a = new Int32Array(N)
  for (let want = 840; ; want *= 2) {
    const s = shake128(seed, want); let j = 0
    for (let o = 0; o + 3 <= s.length && j < N; o += 3) {
      const d1 = s[o]! | ((s[o + 1]! & 15) << 8), d2 = (s[o + 1]! >> 4) | (s[o + 2]! << 4)
      if (d1 < Q) a[j++] = d1
      if (d2 < Q && j < N) a[j++] = d2
    }
    if (j === N) return a
  }
}
/** Algorithm 8: a centred-binomial polynomial from 64η bytes. */
const cbd = (b: Uint8Array, eta: number): Int32Array => {
  const f = new Int32Array(N), bit = (i: number) => (b[i >> 3]! >> (i & 7)) & 1
  for (let i = 0; i < N; i += 1) { let x = 0, y = 0; for (let j = 0; j < eta; j += 1) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j) } f[i] = mod(x - y) }
  return f
}
const prf = (s: Uint8Array, n: number, eta: number) => shake256(concatBytes(s, Uint8Array.of(n)), 64 * eta)

const scheme = (name: string, k: number, eta1: number, eta2: number, du: number, dv: number): KemScheme => {
  const lengths: KemLengths = { seed: 64, publicKey: 384 * k + 32, secretKey: 768 * k + 96, cipherText: 32 * (du * k + dv), sharedSecret: 32, msg: 32 }
  const matrix = (rho: Uint8Array) => Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => sampleNtt(concatBytes(rho, Uint8Array.of(j, i)))))
  /** Algorithm 13. */
  const pkeKeygen = (d: Uint8Array) => {
    const g = sha3_512(concatBytes(d, Uint8Array.of(k))), rho = g.subarray(0, 32), sigma = g.subarray(32)
    const A = matrix(rho); let n = 0
    const s = Array.from({ length: k }, () => ntt(cbd(prf(sigma, n++, eta1), eta1)))
    const e = Array.from({ length: k }, () => ntt(cbd(prf(sigma, n++, eta1), eta1)))
    const t = e.map((ei, i) => { const acc = Int32Array.from(ei); for (let j = 0; j < k; j += 1) mulAdd(acc, A[i]![j]!, s[j]!); return acc })
    return { ek: concatBytes(...t.map((p) => encode(p, 12)), rho), dk: concatBytes(...s.map((p) => encode(p, 12))) }
  }
  /** Algorithm 14. */
  const pkeEncrypt = (ek: Uint8Array, m: Uint8Array, r: Uint8Array): Uint8Array => {
    const t = Array.from({ length: k }, (_, i) => decode(ek.subarray(384 * i, 384 * (i + 1)), 12)), A = matrix(ek.subarray(384 * k)); let n = 0
    const y = Array.from({ length: k }, () => ntt(cbd(prf(r, n++, eta1), eta1)))
    const e1 = Array.from({ length: k }, () => cbd(prf(r, n++, eta2), eta2)), e2 = cbd(prf(r, n, eta2), eta2)
    const u = e1.map((e, i) => { const acc = new Int32Array(N); for (let j = 0; j < k; j += 1) mulAdd(acc, A[j]![i]!, y[j]!); return invNtt(acc).map((x, c) => (x + e[c]!) % Q) })
    const tv = new Int32Array(N); for (let j = 0; j < k; j += 1) mulAdd(tv, t[j]!, y[j]!)
    const mu = decompress(decode(m, 1), 1), v = invNtt(tv).map((x, c) => (x + e2[c]! + mu[c]!) % Q)
    return concatBytes(...u.map((p) => encode(compress(p, du), du)), encode(compress(v, dv), dv))
  }
  /** Algorithm 15. */
  const pkeDecrypt = (dk: Uint8Array, c: Uint8Array): Uint8Array => {
    const u = Array.from({ length: k }, (_, i) => ntt(decompress(decode(c.subarray(32 * du * i, 32 * du * (i + 1)), du), du)))
    const v = decompress(decode(c.subarray(32 * du * k), dv), dv), su = new Int32Array(N)
    for (let i = 0; i < k; i += 1) mulAdd(su, decode(dk.subarray(384 * i, 384 * (i + 1)), 12), u[i]!)
    const w = invNtt(su).map((x, c) => mod(v[c]! - x))
    return encode(compress(w, 1), 1)
  }
  const checkPublicKey = (ek: Uint8Array): boolean => {
    if (!(ek instanceof Uint8Array) || ek.length !== lengths.publicKey) return false
    for (let i = 0; i < k; i += 1) { const part = ek.subarray(384 * i, 384 * (i + 1)); if (!equalBytes(encode(decode(part, 12), 12), part)) return false }
    return true
  }
  const checkSecretKey = (dk: Uint8Array): boolean =>
    dk instanceof Uint8Array && dk.length === lengths.secretKey && equalBytes(sha3_256(dk.subarray(384 * k, 768 * k + 32)), dk.subarray(768 * k + 32, 768 * k + 64))
  return {
    name, lengths, checkPublicKey, checkSecretKey,
    /** Algorithm 16 (and 19 when no seed is given): seed = d‖z. */
    keygen(seed = randomBytes(64)) {
      need('seed', seed, 64)
      const { ek, dk } = pkeKeygen(seed.subarray(0, 32))
      return { publicKey: ek, secretKey: concatBytes(dk, ek, sha3_256(ek), seed.subarray(32)) }
    },
    /** Algorithm 17 (and 20 when no m is given), after the §7.2 checks. */
    encapsulate(publicKey, m = randomBytes(32)) {
      need('publicKey', publicKey, lengths.publicKey); need('m', m, 32)
      if (!checkPublicKey(publicKey)) throw new RangeError(PROSE.quantumProcessingMlKem_modulus)
      const g = sha3_512(concatBytes(m, sha3_256(publicKey)))
      return { sharedSecret: Uint8Array.from(g.subarray(0, 32)), cipherText: pkeEncrypt(publicKey, m, g.subarray(32)) }
    },
    /** Algorithm 18 (and 21), after the §7.3 checks; a tampered ciphertext yields the implicit-rejection key J(z‖c), never a throw. */
    decapsulate(cipherText, secretKey) {
      need('cipherText', cipherText, lengths.cipherText); need('secretKey', secretKey, lengths.secretKey)
      if (!checkSecretKey(secretKey)) throw new RangeError(PROSE.quantumProcessingMlKem_hash)
      const dk = secretKey.subarray(0, 384 * k), ek = secretKey.subarray(384 * k, 768 * k + 32)
      const h = secretKey.subarray(768 * k + 32, 768 * k + 64), z = secretKey.subarray(768 * k + 64)
      const m = pkeDecrypt(dk, cipherText), g = sha3_512(concatBytes(m, h)), reject = shake256(concatBytes(z, cipherText), 32)
      const same = equalBytes(pkeEncrypt(ek, m, g.subarray(32)), cipherText), out = new Uint8Array(32)
      for (let i = 0; i < 32; i += 1) out[i] = same ? g[i]! : reject[i]!
      return out
    },
  }
}
export const ML_KEM_512: KemScheme = scheme('ML-KEM-512', 2, 3, 2, 10, 4)
export const ML_KEM_768: KemScheme = scheme('ML-KEM-768', 3, 2, 2, 10, 4)
export const ML_KEM_1024: KemScheme = scheme('ML-KEM-1024', 4, 2, 2, 11, 5)
export const ML_KEM = { 'ML-KEM-512': ML_KEM_512, 'ML-KEM-768': ML_KEM_768, 'ML-KEM-1024': ML_KEM_1024 } as const
