import { messages as PROSE } from './messages.ts'
import { proseFill } from './diagnostics.ts'
import { s224, s384, sha3_256, sha3_512, shake128, shake256 } from './fips202.ts'
/** FIPS 180-4 §4.2.2-3 and §5.3.3-5: the constants are the first 64 bits of the fractional parts of the cube roots of the first 80 primes, the
 *  initial hash those of the square roots of the first 8; SHA-256 keeps the first 64 constants and the first 32 bits of each; derived, never copied */
const PRIMES: number[] = []; for (let n = 2; PRIMES.length < 80; n++) if (PRIMES.every((p) => n % p)) PRIMES.push(n)
const root = (x: bigint, k: bigint) => { let r = 1n << BigInt(Math.ceil(x.toString(2).length / Number(k))), y; while ((y = ((k - 1n) * r + x / r ** (k - 1n)) / k) < r) r = y; return r }
const M64 = (1n << 64n) - 1n, K512 = PRIMES.map((p) => root(BigInt(p) << 192n, 3n) & M64), H512 = PRIMES.slice(0, 8).map((p) => root(BigInt(p) << 128n, 2n) & M64)
/** FIPS 180-4 §5.3.4: SHA-384's initial hash is the first 64 bits of the fractional parts of the square roots of the 9th through 16th primes; derived, never copied */
const H384 = PRIMES.slice(8, 16).map((p) => root(BigInt(p) << 128n, 2n) & M64)
const K = Int32Array.from(K512.slice(0, 64), (x) => Number(x >> 32n)) // no cap: SHA-256's fixed 64 round constants, structural — not a read or walk cap
const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n))
/** The Merkle–Damgård padding SHA-256, SHA-1 (big-endian) and MD5 (little-endian) share: the message, 0x80, zeros to a 64-byte block, its bit length last. */
const mdPad = (message: Uint8Array, le = false, bitLength = message.length * 8): DataView => {
  if (!Number.isSafeInteger(bitLength) || bitLength < 0 || bitLength > message.length * 8) throw new RangeError(PROSE.quantumProcessingHashes_bitLength)
  const used = Math.ceil(bitLength / 8), partial = bitLength & 7, padded = new Uint8Array(Math.ceil((bitLength + 65) / 512) * 64), dv = new DataView(padded.buffer)
  padded.set(message.subarray(0, used))
  if (partial) padded[used - 1] = (padded[used - 1]! & (0xff << (8 - partial))) | (0x80 >> partial); else padded[used] = 0x80
  dv.setUint32(padded.length - (le ? 4 : 8), Math.floor(bitLength / 0x100000000), le); dv.setUint32(padded.length - (le ? 8 : 4), bitLength >>> 0, le); return dv
}

/** SHA-256 of bytes (FIPS 180-4). O(n), all int32: Int32Arrays wrap mod 2^32 on store, so no word becomes a double. */
/** One SHA-256 compression (FIPS 180-4 §6.2.2) of the 64 bytes at off into h, w the 64-word schedule. */
const sha256Block = (h: Int32Array, dv: DataView, off: number, w: Int32Array): void => {
  for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4)
  for (let i = 16; i < 64; i++) { const x = w[i - 15]!, y = w[i - 2]!; w[i] = w[i - 16]! + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7]! + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) }
  let a = h[0]!, b = h[1]!, c = h[2]!, d = h[3]!, e = h[4]!, f = h[5]!, g = h[6]!, hh = h[7]!
  for (let i = 0; i < 64; i++) {
    const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i]! + w[i]!) | 0
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0
    hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0
  }
  h[0] = h[0]! + a; h[1] = h[1]! + b; h[2] = h[2]! + c; h[3] = h[3]! + d; h[4] = h[4]! + e; h[5] = h[5]! + f; h[6] = h[6]! + g; h[7] = h[7]! + hh
}
const sha256Out = (h: Int32Array, bytesOut: number): Uint8Array => { const out = new Uint8Array(32), ov = new DataView(out.buffer); h.forEach((x, i) => ov.setInt32(i * 4, x)); return out.slice(0, bytesOut) }
/** SHA-256 of bytes (FIPS 180-4). O(n), all int32: Int32Arrays wrap mod 2^32 on store, so no word becomes a double. */
const sha256Family = (message: Uint8Array, initial: readonly number[], bytesOut: number, bitLength?: number): Uint8Array => {
  const h = Int32Array.from(initial), dv = mdPad(message, false, bitLength), w = new Int32Array(64)
  for (let off = 0; off < dv.byteLength; off += 64) sha256Block(h, dv, off, w)
  return sha256Out(h, bytesOut)
}
const IV256 = H512.map((x) => Number(x >> 32n))
/** FIPS 180-4 §5.3.2: SHA-224's initial hash is the second 32 bits of the fractional parts of the square roots of the 9th–16th primes. */
const IV224 = PRIMES.slice(8, 16).map((p) => Number((root(BigInt(p) << 128n, 2n) & M64) & 0xffffffffn))
export const sha256 = (message: Uint8Array, bitLength?: number): Uint8Array => sha256Family(message, IV256, 32, bitLength)
/** SHA-224 (FIPS 180-4 §6.3): SHA-256's compression from IV224, the digest its first 28 bytes; a pre-hash HashML-DSA admits. */
export const sha224 = (message: Uint8Array, bitLength?: number): Uint8Array => sha256Family(message, IV224, 28, bitLength)
/** SHA-512, pure (FIPS 180-4), each 64-bit word a pair of 32-bit halves so a block costs no allocation: the NIST beacon's precommitment
 *  (SHA-512 of the next pulse's local random value) is verified here, and SHA-384 and SHA-512/t share the same compression. */
const KH = Uint32Array.from(K512, (x) => Number(x >> 32n)), KL = Uint32Array.from(K512, (x) => Number(x & 0xffffffffn))
const TWO32 = 4294967296
const halves = (words: readonly bigint[]): Uint32Array => Uint32Array.from(words.flatMap((x) => [Number(x >> 32n), Number(x & 0xffffffffn)]))
/** FIPS 180-4 §6.4.2: compress every whole 128-byte block of data[0, end) into H (16 halves), W the 160-half schedule. */
const sha512Blocks = (H: Uint32Array, data: Uint8Array, end: number, W: Uint32Array): void => {
  for (let o = 0; o + 128 <= end; o += 128) {
    for (let t = 0; t < 32; t += 1) { const i = o + t * 4; W[t] = (data[i]! << 24) | (data[i + 1]! << 16) | (data[i + 2]! << 8) | data[i + 3]! }
    for (let t = 16; t < 80; t += 1) {
      let h = W[2 * (t - 15)]!, l = W[2 * (t - 15) + 1]!
      const s0h = (((h >>> 1) | (l << 31)) ^ ((h >>> 8) | (l << 24)) ^ (h >>> 7)) >>> 0
      const s0l = (((l >>> 1) | (h << 31)) ^ ((l >>> 8) | (h << 24)) ^ ((l >>> 7) | (h << 25))) >>> 0
      h = W[2 * (t - 2)]!; l = W[2 * (t - 2) + 1]!
      const s1h = (((h >>> 19) | (l << 13)) ^ ((l >>> 29) | (h << 3)) ^ (h >>> 6)) >>> 0
      const s1l = (((l >>> 19) | (h << 13)) ^ ((h >>> 29) | (l << 3)) ^ ((l >>> 6) | (h << 26))) >>> 0
      const lo = s0l + s1l + W[2 * (t - 7) + 1]! + W[2 * (t - 16) + 1]!
      W[2 * t + 1] = lo; W[2 * t] = s0h + s1h + W[2 * (t - 7)]! + W[2 * (t - 16)]! + Math.floor(lo / TWO32)
    }
    let ah = H[0]!, al = H[1]!, bh = H[2]!, bl = H[3]!, ch = H[4]!, cl = H[5]!, dh = H[6]!, dl = H[7]!
    let eh = H[8]!, el = H[9]!, fh = H[10]!, fl = H[11]!, gh = H[12]!, gl = H[13]!, hh = H[14]!, hl = H[15]!
    for (let t = 0; t < 80; t += 1) {
      const S1h = (((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23))) >>> 0
      const S1l = (((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23))) >>> 0
      const chh = ((eh & fh) ^ (~eh & gh)) >>> 0, chl = ((el & fl) ^ (~el & gl)) >>> 0
      const t1l = hl + S1l + chl + KL[t]! + W[2 * t + 1]!, t1h = (hh + S1h + chh + KH[t]! + W[2 * t]! + Math.floor(t1l / TWO32)) >>> 0
      const S0h = (((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25))) >>> 0
      const S0l = (((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25))) >>> 0
      const mjh = ((ah & bh) ^ (ah & ch) ^ (bh & ch)) >>> 0, mjl = ((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0
      const t1lo = t1l >>> 0, t2l = S0l + mjl, t2h = S0h + mjh + Math.floor(t2l / TWO32)
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el
      const el2 = dl + t1lo; eh = (dh + t1h + Math.floor(el2 / TWO32)) >>> 0; el = el2 >>> 0
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al
      const al2 = t1lo + (t2l >>> 0); ah = (t1h + t2h + Math.floor(al2 / TWO32)) >>> 0; al = al2 >>> 0
    }
    const v = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl]
    for (let i = 0; i < 16; i += 2) { const lo = H[i + 1]! + v[i + 1]!; H[i] = H[i]! + v[i]! + Math.floor(lo / TWO32); H[i + 1] = lo }
  }
}
/** A SHA-512-family hash fed in pieces: update(bytes) any number of times, then digest() once; for messages too large to hold (ACVP's LDT). */
export interface Sha512Stream { update(bytes: Uint8Array): Sha512Stream; digest(): Uint8Array }
const sha512StreamOf = (initial: Uint32Array, bytesOut: number): Sha512Stream => {
  const H = Uint32Array.from(initial), W = new Uint32Array(160), buffer = new Uint8Array(128)
  let fill = 0, total = 0, done = false
  const stream: Sha512Stream = {
    update(bytes) {
      if (done) throw new Error(PROSE.quantumProcessingHashes_streamDone)
      let i = 0; total += bytes.length
      if (fill > 0) { const take = Math.min(128 - fill, bytes.length); buffer.set(bytes.subarray(0, take), fill); fill += take; i = take; if (fill === 128) { sha512Blocks(H, buffer, 128, W); fill = 0 } }
      const whole = (bytes.length - i) & ~127
      if (whole > 0) { sha512Blocks(H, bytes.subarray(i, i + whole), whole, W); i += whole }
      if (i < bytes.length) { buffer.set(bytes.subarray(i), 0); fill = bytes.length - i }
      return stream
    },
    digest() { if (done) throw new Error(PROSE.quantumProcessingHashes_streamDone); done = true; return finish(H, W, buffer.subarray(0, fill), total * 8, bytesOut) },
  }
  return stream
}
/** FIPS 180-4 §5.1.2 and §6.4: pad the tail (whose last byte may hold only bitLength mod 8 leading bits) and output the first bytesOut bytes. */
const finish = (H: Uint32Array, W: Uint32Array, tail: Uint8Array, bitLength: number, bytesOut: number): Uint8Array => {
  const used = Math.ceil((bitLength % 1024) / 8), block = new Uint8Array((bitLength % 1024) + 1 + 128 <= 1024 ? 128 : 256)
  block.set(tail.subarray(0, used)); const partial = bitLength & 7
  if (partial) block[used - 1] = (block[used - 1]! & (0xff << (8 - partial))) | (0x80 >> partial); else block[used] = 0x80
  const view = new DataView(block.buffer); view.setUint32(block.length - 8, Math.floor(bitLength / TWO32)); view.setUint32(block.length - 4, bitLength >>> 0)
  sha512Blocks(H, block, block.length, W)
  const out = new Uint8Array(bytesOut), all = new DataView(new ArrayBuffer(64)); H.forEach((x, i) => all.setUint32(i * 4, x))
  out.set(new Uint8Array(all.buffer, 0, bytesOut)); return out
}
const sha512Family = (message: Uint8Array, initial: Uint32Array, bytesOut: number, bitLength = message.length * 8): Uint8Array => {
  if (!Number.isSafeInteger(bitLength) || bitLength < 0 || bitLength > message.length * 8) throw new RangeError(PROSE.quantumProcessingHashes_bitLength)
  const H = Uint32Array.from(initial), W = new Uint32Array(160), whole = Math.floor(bitLength / 1024) * 128
  sha512Blocks(H, message, whole, W)
  return finish(H, W, message.subarray(whole), bitLength, bytesOut)
}
const IV512 = halves(H512), IV384 = halves(H384)
/** FIPS 180-4 §5.3.6: SHA-512/t's initial hash is SHA-512 of "SHA-512/t" from H512 with every byte XORed by 0xa5. */
const ivOf512t = (t: number): Uint32Array => {
  const H = sha512Family(new TextEncoder().encode(`SHA-512/${t}`), IV512.map((x) => (x ^ 0xa5a5a5a5) >>> 0), 64), v = new DataView(H.buffer)
  return Uint32Array.from({ length: 16 }, (_, i) => v.getUint32(i * 4))
}
const IV512_224 = ivOf512t(224), IV512_256 = ivOf512t(256)
export const sha512 = (message: Uint8Array, bitLength?: number): Uint8Array => sha512Family(message, IV512, 64, bitLength)
/** SHA-384, pure (FIPS 180-4 §6.5): SHA-512's compression from H384, the digest its first six words; CNSA 2.0's hash beside SHA-512. */
export const sha384 = (message: Uint8Array, bitLength?: number): Uint8Array => sha512Family(message, IV384, 48, bitLength)
/** SHA-512/224 and SHA-512/256 (FIPS 180-4 §6.6-7): the pre-hashes ML-DSA's HashML-DSA admits beside the CNSA hashes. */
export const sha512_224 = (message: Uint8Array, bitLength?: number): Uint8Array => sha512Family(message, IV512_224, 28, bitLength)
export const sha512_256 = (message: Uint8Array, bitLength?: number): Uint8Array => sha512Family(message, IV512_256, 32, bitLength)
export const sha512Stream = (): Sha512Stream => sha512StreamOf(IV512, 64)
export const sha384Stream = (): Sha512Stream => sha512StreamOf(IV384, 48)
export const sha512_224Stream = (): Sha512Stream => sha512StreamOf(IV512_224, 28)
export const sha512_256Stream = (): Sha512Stream => sha512StreamOf(IV512_256, 32)
export const sha3_224 = (m: Uint8Array, bitLength?: number): Uint8Array => s224!(m, bitLength)
export const sha3_384 = (m: Uint8Array, bitLength?: number): Uint8Array => s384!(m, bitLength)
/** The twelve approved hashes by their ACVP names, each over the first bitLength bits of its input. */
export type HashName = 'SHA2-224' | 'SHA2-256' | 'SHA2-384' | 'SHA2-512' | 'SHA2-512/224' | 'SHA2-512/256' | 'SHA3-224' | 'SHA3-256' | 'SHA3-384' | 'SHA3-512' | 'SHAKE-128' | 'SHAKE-256'
/** With the last arc of each OID 2.16.840.1.101.3.4.2.x; SHAKE128 at 256 bits and SHAKE256 at 512, as FIPS 186-5, 204 and 205 fix them. */
export const APPROVED_HASHES: Record<HashName, { oid: number; hash: (m: Uint8Array, bitLength?: number) => Uint8Array }> = {
  'SHA2-256': { oid: 1, hash: (m, n) => sha256(m, n) }, 'SHA2-384': { oid: 2, hash: (m, n) => sha384(m, n) }, 'SHA2-512': { oid: 3, hash: (m, n) => sha512(m, n) }, 'SHA2-224': { oid: 4, hash: (m, n) => sha224(m, n) },
  'SHA2-512/224': { oid: 5, hash: (m, n) => sha512_224(m, n) }, 'SHA2-512/256': { oid: 6, hash: (m, n) => sha512_256(m, n) },
  'SHA3-224': { oid: 7, hash: (m, n) => sha3_224(m, n) }, 'SHA3-256': { oid: 8, hash: (m, n) => sha3_256(m, n) }, 'SHA3-384': { oid: 9, hash: (m, n) => sha3_384(m, n) }, 'SHA3-512': { oid: 10, hash: (m, n) => sha3_512(m, n) },
  'SHAKE-128': { oid: 11, hash: (m, n) => shake128(m, 32, n) }, 'SHAKE-256': { oid: 12, hash: (m, n) => shake256(m, 64, n) },
}
