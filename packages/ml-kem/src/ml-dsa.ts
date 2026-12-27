import { messages as PROSE } from './messages.ts'
import { proseFill } from './diagnostics.ts'
import { APPROVED_HASHES, type HashName } from './hashes.ts'
import { concatBytes, equalBytes, randomBytes, type KeyPair } from './bytes.ts'
import { shake128, shake256 } from './fips202.ts'
// ML-DSA (FIPS 204), computed natively: the internal algorithms (6–8) under the external pure and pre-hash interfaces (2–5) and the
// external-μ form, for the three parameter sets; ML-DSA-87 is CNSA 2.0's signature, 44 and 65 are the same code with other sizes.

const DSA_Q = 8380417, DSA_N = 256, D = 13
export type DsaLengths = { seed: 32; publicKey: number; secretKey: number; signature: number }
/** The pre-hashes HashML-DSA admits (FIPS 204 §5.4), by the names ACVP uses. */
export type PreHash = HashName
/** context: at most 255 bytes; random: 32 bytes of rnd; deterministic: rnd = 0³²; preHash: sign PH(M) as HashML-DSA. */
export type SignOptions = { context?: Uint8Array; random?: Uint8Array; deterministic?: boolean; preHash?: PreHash }
export type VerifyOptions = { context?: Uint8Array; preHash?: PreHash }
export type DsaScheme = {
  readonly name: string
  readonly lengths: DsaLengths
  keygen(seed?: Uint8Array): KeyPair
  sign(message: Uint8Array, secretKey: Uint8Array, options?: SignOptions): Uint8Array
  /** Never throws: any malformed input is false. */
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array, options?: VerifyOptions): boolean
  /** Algorithm 7 on a formatted M′, or on μ itself when mu is true (the external-μ form). */
  signInternal(mPrime: Uint8Array, secretKey: Uint8Array, rnd: Uint8Array, mu?: boolean): Uint8Array
  /** Algorithm 8 on a formatted M′, or on μ itself when mu is true; never throws. */
  verifyInternal(signature: Uint8Array, mPrime: Uint8Array, publicKey: Uint8Array, mu?: boolean): boolean
}

const PRE_HASH = APPROVED_HASHES
/** ζ = 1753 to the bit-reversed 8-bit index; computed on first use, never copied. */
let zetas: Int32Array | null = null
const mulmod = (a: number, b: number) => (a * b) % DSA_Q
const dsaPowmod = (b: number, e: number) => { let r = 1; for (let x = b; e > 0; e >>= 1, x = mulmod(x, x)) if (e & 1) r = mulmod(r, x); return r }
const rev8 = (i: number) => { let r = 0; for (let b = 0; b < 8; b += 1) r |= ((i >> b) & 1) << (7 - b); return r }
const zetaTable = () => zetas ??= Int32Array.from({ length: 256 }, (_, i) => dsaPowmod(1753, rev8(i)))
const dsaMod = (x: number) => ((x % DSA_Q) + DSA_Q) % DSA_Q
/** Algorithm 41. */
const dsaNtt = (f: Int32Array): Int32Array => {
  const w = Int32Array.from(f, dsaMod), z = zetaTable(); let m = 0
  for (let len = 128; len >= 1; len >>= 1) for (let start = 0; start < DSA_N; start += 2 * len) {
    const zeta = z[++m]!
    for (let j = start; j < start + len; j += 1) { const t = mulmod(zeta, w[j + len]!); w[j + len] = dsaMod(w[j]! - t); w[j] = (w[j]! + t) % DSA_Q }
  }
  return w
}
/** Algorithm 42, scaled by 256⁻¹ = 8347681. */
const dsaInvNtt = (f: Int32Array): Int32Array => {
  const w = Int32Array.from(f), z = zetaTable(); let m = 256
  for (let len = 1; len < DSA_N; len <<= 1) for (let start = 0; start < DSA_N; start += 2 * len) {
    const zeta = DSA_Q - z[--m]!
    for (let j = start; j < start + len; j += 1) { const t = w[j]!; w[j] = (t + w[j + len]!) % DSA_Q; w[j + len] = mulmod(zeta, dsaMod(t - w[j + len]!)) }
  }
  for (let j = 0; j < DSA_N; j += 1) w[j] = mulmod(w[j]!, 8347681)
  return w
}
const pointwise = (a: Int32Array, b: Int32Array) => a.map((x, i) => mulmod(x, b[i]!))
const dsaAdd = (a: Int32Array, b: Int32Array) => a.map((x, i) => (x + b[i]!) % DSA_Q)
const sub = (a: Int32Array, b: Int32Array) => a.map((x, i) => dsaMod(x - b[i]!))
/** r dsaMod± α: the representative in (−α/2, α/2]. */
const modPm = (r: number, alpha: number) => { const x = ((r % alpha) + alpha) % alpha; return x > alpha >> 1 ? x - alpha : x }
const centred = (x: number) => (x > (DSA_Q - 1) >> 1 ? x - DSA_Q : x)
const infNorm = (f: Int32Array) => { let m = 0; for (const x of f) { const a = Math.abs(centred(x)); if (a > m) m = a } return m }
const bitlen = (x: number) => (x === 0 ? 0 : Math.floor(Math.log2(x)) + 1)
/** Algorithms 16–19: little-endian packing of coefficients in [0, 2^bits). */
const pack = (values: ArrayLike<number>, bits: number): Uint8Array => {
  const out = new Uint8Array((values.length * bits) / 8); let acc = 0, have = 0, o = 0
  for (let i = 0; i < values.length; i += 1) { acc += values[i]! * 2 ** have; have += bits; while (have >= 8) { out[o++] = acc % 256; acc = Math.floor(acc / 256); have -= 8 } }
  return out
}
const unpack = (bytes: Uint8Array, bits: number, count = DSA_N): Int32Array => {
  const out = new Int32Array(count); let acc = 0, have = 0, o = 0
  for (let i = 0; i < count; i += 1) { while (have < bits) { acc += bytes[o++]! * 2 ** have; have += 8 } out[i] = acc % 2 ** bits; acc = Math.floor(acc / 2 ** bits); have -= bits }
  return out
}
/** BitPack(w, a, b): each coefficient in [−a, b] stored as b − w. */
const bitPack = (f: Int32Array, a: number, b: number) => pack(Array.from(f, (x) => b - centred(x)), bitlen(a + b))
const bitUnpack = (bytes: Uint8Array, a: number, b: number) => unpack(bytes, bitlen(a + b)).map((x) => dsaMod(b - x))
/** Algorithm 30: a uniform transformed polynomial by rejection from SHAKE128(ρ‖s‖r). */
const rejNttPoly = (seed: Uint8Array): Int32Array => {
  const a = new Int32Array(DSA_N)
  for (let want = 840; ; want *= 2) {
    const s = shake128(seed, want); let j = 0
    for (let o = 0; o + 3 <= s.length && j < DSA_N; o += 3) { const t = s[o]! | (s[o + 1]! << 8) | ((s[o + 2]! & 0x7f) << 16); if (t < DSA_Q) a[j++] = t }
    if (j === DSA_N) return a
  }
}
/** Algorithm 31: a polynomial with coefficients in [−η, η] by rejection from SHAKE256(ρ′‖r). */
const rejBoundedPoly = (seed: Uint8Array, eta: number): Int32Array => {
  const a = new Int32Array(DSA_N)
  const half = (b: number): number | null => (eta === 2 ? (b < 15 ? 2 - (b % 5) : null) : b < 9 ? 4 - b : null)
  for (let want = 272; ; want *= 2) {
    const s = shake256(seed, want); let j = 0
    for (let o = 0; o < s.length && j < DSA_N; o += 1) {
      const z0 = half(s[o]! & 15), z1 = half(s[o]! >> 4)
      if (z0 !== null) a[j++] = dsaMod(z0)
      if (z1 !== null && j < DSA_N) a[j++] = dsaMod(z1)
    }
    if (j === DSA_N) return a
  }
}
/** Algorithm 29: c with τ coefficients ±1, from SHAKE256(c̃). */
const sampleInBall = (seed: Uint8Array, tau: number): Int32Array => {
  const c = new Int32Array(DSA_N)
  for (let want = 272; ; want *= 2) {
    const s = shake256(seed, want); let o = 8, ok = true
    c.fill(0)
    for (let i = DSA_N - tau; i < DSA_N; i += 1) {
      let j: number
      do { if (o >= s.length) { ok = false; break } j = s[o++]! } while (j > i)
      if (!ok) break
      const bit = (s[(i + tau - DSA_N) >> 3]! >> ((i + tau - DSA_N) & 7)) & 1
      c[i] = c[j!]!; c[j!] = bit ? DSA_Q - 1 : 1
    }
    if (ok) return c
  }
}
const u16 = (x: number) => Uint8Array.of(x & 0xff, x >> 8)
const dsaNeed = (what: string, bytes: Uint8Array, length: number) => { if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new RangeError(proseFill(PROSE.quantumProcessingMlDsa_length, what, length)) }

const dsaScheme = (name: string, k: number, l: number, eta: number, tau: number, lambda: number, gamma1: number, gamma2: number, omega: number): DsaScheme => {
  const beta = tau * eta, ctilde = lambda / 4, etaBits = bitlen(2 * eta), zBits = 1 + bitlen(gamma1 - 1), w1Bits = bitlen((DSA_Q - 1) / (2 * gamma2) - 1)
  const lengths: DsaLengths = { seed: 32, publicKey: 32 + 320 * k, secretKey: 128 + 32 * ((k + l) * etaBits + D * k), signature: ctilde + 32 * l * zBits + omega + k }
  const expandA = (rho: Uint8Array) => Array.from({ length: k }, (_, r) => Array.from({ length: l }, (_, s) => rejNttPoly(concatBytes(rho, Uint8Array.of(s, r)))))
  const matVec = (A: Int32Array[][], v: Int32Array[]) => A.map((row) => row.reduce((acc, a, j) => dsaAdd(acc, pointwise(a, v[j]!)), new Int32Array(DSA_N)))
  /** Algorithm 36: (r1, r0) with r ≡ r1·2γ2 + r0. */
  const decompose = (r: number): [number, number] => { const rp = dsaMod(r); let r0 = modPm(rp, 2 * gamma2); if (rp - r0 === DSA_Q - 1) return [0, r0 - 1]; return [(rp - r0) / (2 * gamma2), r0] }
  const high = (f: Int32Array) => f.map((x) => decompose(x)[0])
  const useHint = (h: Uint8Array, r: Int32Array) => { const m = (DSA_Q - 1) / (2 * gamma2); return r.map((x, i) => { const [r1, r0] = decompose(x); return h[i] ? (r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m) : r1 }) }
  const w1Encode = (w1: Int32Array[]) => concatBytes(...w1.map((p) => pack(p, w1Bits)))
  const pkDecode = (pk: Uint8Array) => ({ rho: pk.subarray(0, 32), t1: Array.from({ length: k }, (_, i) => unpack(pk.subarray(32 + 320 * i, 32 + 320 * (i + 1)), 10)) })
  const skDecode = (sk: Uint8Array) => {
    let o = 128; const take = (n: number) => sk.subarray(o, (o += n))
    const s1 = Array.from({ length: l }, () => bitUnpack(take(32 * etaBits), eta, eta)), s2 = Array.from({ length: k }, () => bitUnpack(take(32 * etaBits), eta, eta))
    const t0 = Array.from({ length: k }, () => bitUnpack(take(32 * D), 2 ** (D - 1) - 1, 2 ** (D - 1)))
    return { rho: sk.subarray(0, 32), K: sk.subarray(32, 64), tr: sk.subarray(64, 128), s1, s2, t0 }
  }
  /** Algorithms 20–21: the hint as ω indices and k running counts; null for any non-canonical encoding. */
  const hintPack = (h: Uint8Array[]) => { const y = new Uint8Array(omega + k); let idx = 0; h.forEach((p, i) => { p.forEach((bit, j) => { if (bit) y[idx++] = j }); y[omega + i] = idx }); return y }
  const hintUnpack = (y: Uint8Array): Uint8Array[] | null => {
    const h = Array.from({ length: k }, () => new Uint8Array(DSA_N)); let idx = 0
    for (let i = 0; i < k; i += 1) {
      const end = y[omega + i]!; if (end < idx || end > omega) return null
      const first = idx
      while (idx < end) { if (idx > first && y[idx - 1]! >= y[idx]!) return null; h[i]![y[idx]!] = 1; idx += 1 }
    }
    for (let i = idx; i < omega; i += 1) if (y[i] !== 0) return null
    return h
  }
  const keygenInternal = (xi: Uint8Array) => {
    const seeds = shake256(concatBytes(xi, Uint8Array.of(k, l)), 128), rho = seeds.subarray(0, 32), rhoP = seeds.subarray(32, 96), K = seeds.subarray(96)
    const A = expandA(rho)
    const s1 = Array.from({ length: l }, (_, r) => rejBoundedPoly(concatBytes(rhoP, u16(r)), eta)), s2 = Array.from({ length: k }, (_, r) => rejBoundedPoly(concatBytes(rhoP, u16(r + l)), eta))
    const t = matVec(A, s1.map(dsaNtt)).map((p, i) => dsaAdd(dsaInvNtt(p), s2[i]!))
    const t1 = t.map((p) => p.map((x) => (x - modPm(x, 2 ** D)) / 2 ** D)), t0 = t.map((p) => p.map((x) => dsaMod(modPm(x, 2 ** D))))
    const pk = concatBytes(rho, ...t1.map((p) => pack(p, 10))), tr = shake256(pk, 64)
    const sk = concatBytes(rho, K, tr, ...s1.map((p) => bitPack(p, eta, eta)), ...s2.map((p) => bitPack(p, eta, eta)), ...t0.map((p) => bitPack(p, 2 ** (D - 1) - 1, 2 ** (D - 1))))
    return { publicKey: pk, secretKey: sk }
  }
  const signInternal = (mPrime: Uint8Array, sk: Uint8Array, rnd: Uint8Array, isMu = false): Uint8Array => {
    dsaNeed('secretKey', sk, lengths.secretKey); dsaNeed('rnd', rnd, 32); if (isMu) dsaNeed('mu', mPrime, 64)
    const { rho, K, tr, s1, s2, t0 } = skDecode(sk), s1h = s1.map(dsaNtt), s2h = s2.map(dsaNtt), t0h = t0.map(dsaNtt), A = expandA(rho)
    const mu = isMu ? mPrime : shake256(concatBytes(tr, mPrime), 64), rhoPP = shake256(concatBytes(K, rnd, mu), 64)
    for (let kappa = 0; ; kappa += l) {
      const y = Array.from({ length: l }, (_, r) => bitUnpack(shake256(concatBytes(rhoPP, u16(kappa + r)), 32 * zBits), gamma1 - 1, gamma1))
      const w = matVec(A, y.map(dsaNtt)).map(dsaInvNtt), w1 = w.map(high)
      const ct = shake256(concatBytes(mu, w1Encode(w1)), ctilde), ch = dsaNtt(sampleInBall(ct, tau))
      const cs1 = s1h.map((p) => dsaInvNtt(pointwise(ch, p))), cs2 = s2h.map((p) => dsaInvNtt(pointwise(ch, p)))
      const z = y.map((p, i) => dsaAdd(p, cs1[i]!)), wcs2 = w.map((p, i) => sub(p, cs2[i]!))
      if (z.some((p) => infNorm(p) >= gamma1 - beta) || wcs2.some((p) => { let m = 0; for (const x of p) m = Math.max(m, Math.abs(decompose(x)[1])); return m >= gamma2 - beta })) continue
      const ct0 = t0h.map((p) => dsaInvNtt(pointwise(ch, p)))
      if (ct0.some((p) => infNorm(p) >= gamma2)) continue
      const h = wcs2.map((p, i) => { const r = dsaAdd(p, ct0[i]!); return Uint8Array.from(p, (x, j) => (decompose(x)[0] !== decompose(r[j]!)[0] ? 1 : 0)) })
      if (h.reduce((n, p) => n + p.reduce((m, b) => m + b, 0), 0) > omega) continue
      return concatBytes(ct, ...z.map((p) => bitPack(p, gamma1 - 1, gamma1)), hintPack(h))
    }
  }
  const verifyInternal = (sig: Uint8Array, mPrime: Uint8Array, pk: Uint8Array, isMu = false): boolean => {
    try {
      if (!(sig instanceof Uint8Array) || !(pk instanceof Uint8Array) || !(mPrime instanceof Uint8Array)) return false
      if (sig.length !== lengths.signature || pk.length !== lengths.publicKey || (isMu && mPrime.length !== 64)) return false
      const { rho, t1 } = pkDecode(pk), ct = sig.subarray(0, ctilde)
      const z = Array.from({ length: l }, (_, i) => bitUnpack(sig.subarray(ctilde + 32 * zBits * i, ctilde + 32 * zBits * (i + 1)), gamma1 - 1, gamma1))
      const h = hintUnpack(sig.subarray(ctilde + 32 * zBits * l)); if (!h) return false
      if (z.some((p) => infNorm(p) >= gamma1 - beta)) return false
      const mu = isMu ? mPrime : shake256(concatBytes(shake256(pk, 64), mPrime), 64), ch = dsaNtt(sampleInBall(ct, tau)), A = expandA(rho)
      const az = matVec(A, z.map(dsaNtt))
      const w = az.map((p, i) => dsaInvNtt(sub(p, pointwise(ch, dsaNtt(t1[i]!.map((x) => mulmod(x, 2 ** D)))))))
      const w1 = w.map((p, i) => useHint(h[i]!, p))
      return equalBytes(shake256(concatBytes(mu, w1Encode(w1)), ctilde), ct)
    } catch { return false }
  }
  /** Algorithms 2–5: M′ = 0 ‖ |ctx| ‖ ctx ‖ M, or 1 ‖ |ctx| ‖ ctx ‖ OID ‖ PH(M) for HashML-DSA. */
  const formatted = (message: Uint8Array, context: Uint8Array, preHash?: PreHash): Uint8Array => {
    if (context.length > 255) throw new RangeError(proseFill(PROSE.quantumProcessingMlDsa_context, context.length))
    if (!preHash) return concatBytes(Uint8Array.of(0, context.length), context, message)
    const ph = PRE_HASH[preHash]; if (!ph) throw new RangeError(proseFill(PROSE.quantumProcessingMlDsa_preHash, String(preHash)))
    return concatBytes(Uint8Array.of(1, context.length), context, Uint8Array.of(0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, ph.oid), ph.hash(message))
  }
  return {
    name, lengths, signInternal, verifyInternal,
    /** Algorithm 1 (and 6): ξ is 32 bytes, drawn fresh when not given. */
    keygen(seed = randomBytes(32)) { dsaNeed('seed', seed, 32); return keygenInternal(seed) },
    sign(message, secretKey, options = {}) {
      const rnd = options.deterministic ? new Uint8Array(32) : options.random ?? randomBytes(32)
      if (options.deterministic && options.random) throw new RangeError(PROSE.quantumProcessingMlDsa_deterministic)
      return signInternal(formatted(message, options.context ?? new Uint8Array(0), options.preHash), secretKey, rnd)
    },
    verify(signature, message, publicKey, options = {}) {
      try { return verifyInternal(signature, formatted(message, options.context ?? new Uint8Array(0), options.preHash), publicKey) } catch { return false }
    },
  }
}
export const ML_DSA_87: DsaScheme = dsaScheme('ML-DSA-87', 8, 7, 2, 60, 256, 2 ** 19, (DSA_Q - 1) / 32, 75)
