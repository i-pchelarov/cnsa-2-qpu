import { PROSE } from "./diagnostics.js";
import { TABLES } from "./tables.js";
/** SHA-3 and SHAKE (FIPS 202), pure Keccak-f[1600] over 64-bit lanes held as 32-bit halves: the sponge hash family beside SHA-2, for domains that require Keccak; KAT-verified, never a stub. */
const KECCAK_RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
/** Keccak-f[1600] on 32-bit halves (lane i is s[2i] low, s[2i+1] high), its ρ offsets and π positions walked from (1, 0) by
 *  (x, y) → (y, 2x + 3y) as FIPS 202 §3.2.2-3 define them, so a permutation allocates nothing. */
const KECCAK_PI = [], KECCAK_RHO = [];
for (let t = 0, x = 1, y = 0; t < 24; t += 1) {
    const X = y, Y = (2 * x + 3 * y) % 5;
    KECCAK_PI.push(X + 5 * Y);
    KECCAK_RHO.push((((t + 1) * (t + 2)) / 2) % 64);
    x = X;
    y = Y;
}
const RC_LO = Uint32Array.from(KECCAK_RC, (r) => Number(r & 0xffffffffn)), RC_HI = Uint32Array.from(KECCAK_RC, (r) => Number(r >> 32n));
const KECCAK_C = new Uint32Array(10);
export const keccakF = (s) => {
    for (let round = 0; round < 24; round += 1) {
        for (let x = 0; x < 10; x += 1)
            KECCAK_C[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
        for (let x = 0; x < 10; x += 2) {
            const p = (x + 8) % 10, n = (x + 2) % 10, lo = KECCAK_C[n], hi = KECCAK_C[n + 1];
            const dLo = KECCAK_C[p] ^ ((lo << 1) | (hi >>> 31)), dHi = KECCAK_C[p + 1] ^ ((hi << 1) | (lo >>> 31));
            s[x] ^= dLo;
            s[x + 1] ^= dHi;
            s[x + 10] ^= dLo;
            s[x + 11] ^= dHi;
            s[x + 20] ^= dLo;
            s[x + 21] ^= dHi;
            s[x + 30] ^= dLo;
            s[x + 31] ^= dHi;
            s[x + 40] ^= dLo;
            s[x + 41] ^= dHi;
        }
        let curLo = s[2], curHi = s[3];
        for (let t = 0; t < 24; t += 1) {
            const r = KECCAK_RHO[t], i = 2 * KECCAK_PI[t], nextLo = s[i], nextHi = s[i + 1];
            if (r < 32) {
                s[i] = (curLo << r) | (curHi >>> (32 - r));
                s[i + 1] = (curHi << r) | (curLo >>> (32 - r));
            }
            else {
                const q = r - 32;
                s[i] = (curHi << q) | (curLo >>> (32 - q));
                s[i + 1] = (curLo << q) | (curHi >>> (32 - q));
            }
            curLo = nextLo;
            curHi = nextHi;
        }
        // χ on each plane of five lanes (ten halves): a[x] ^= ¬a[x+1] ∧ a[x+2], held in locals so no lane is read after it is written.
        for (let y = 0; y < 50; y += 10) {
            const a0 = s[y], a1 = s[y + 1], a2 = s[y + 2], a3 = s[y + 3], a4 = s[y + 4], a5 = s[y + 5], a6 = s[y + 6], a7 = s[y + 7], a8 = s[y + 8], a9 = s[y + 9];
            s[y] = a0 ^ (~a2 & a4);
            s[y + 1] = a1 ^ (~a3 & a5);
            s[y + 2] = a2 ^ (~a4 & a6);
            s[y + 3] = a3 ^ (~a5 & a7);
            s[y + 4] = a4 ^ (~a6 & a8);
            s[y + 5] = a5 ^ (~a7 & a9);
            s[y + 6] = a6 ^ (~a8 & a0);
            s[y + 7] = a7 ^ (~a9 & a1);
            s[y + 8] = a8 ^ (~a0 & a2);
            s[y + 9] = a9 ^ (~a1 & a3);
        }
        s[0] ^= RC_LO[round];
        s[1] ^= RC_HI[round];
    }
};
/** The sponge over the first bitLength bits of msg (FIPS 202 Appendix B trailing bits), then pad's domain bits and pad10*1. */
const keccak = (rateBits, pad, outLen, msg, bitLength = msg.length * 8) => {
    if (!Number.isSafeInteger(bitLength) || bitLength < 0 || bitLength > msg.length * 8)
        throw new RangeError(PROSE.quantumProcessingHashes_bitLength);
    const s = new Uint32Array(50), rate = rateBits / 8, full = bitLength >> 3, partial = bitLength & 7;
    const tail = partial ? ((msg[full] >> (8 - partial)) & ((1 << partial) - 1)) : 0;
    const padBits = 32 - Math.clz32(pad), trailing = tail | (pad << partial), needByte = partial + padBits >= 8 ? 1 : 0;
    const padded = new Uint8Array(Math.max(1, Math.ceil((full + 1 + needByte) / rate)) * rate);
    padded.set(msg.subarray(0, full));
    padded[full] = trailing & 0xff;
    if (trailing > 0xff)
        padded[full + 1] = trailing >> 8;
    padded[padded.length - 1] = padded[padded.length - 1] | 0x80;
    for (let off = 0; off < padded.length; off += rate) {
        for (let i = 0; i < rate; i += 1)
            s[i >> 2] ^= padded[off + i] << (8 * (i & 3));
        keccakF(s);
    }
    const out = new Uint8Array(outLen);
    let got = 0;
    while (got < outLen) {
        for (let i = 0; i < rate && got < outLen; i += 1)
            out[got++] = (s[i >> 2] >>> (8 * (i & 3))) & 0xff;
        if (got < outLen)
            keccakF(s);
    }
    return out;
};
export const SPONGES = TABLES.SPONGES.map((s) => ({ ...s, rate: 1600 - s.capacity, pad: [...s.suffix, '1'].reduce((n, b, i) => n | (Number(b) << i), 0) }));
const sponge = (name) => { const s = SPONGES.find((x) => x.name === name); return (m, bitLength, outBytes = s.bytes ?? 0) => keccak(s.rate, s.pad, outBytes, m, bitLength); };
export const [s224, s256, s384, s512, x128, x256] = ['SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512', 'SHAKE128', 'SHAKE256'].map(sponge);
export const sha3_256 = (m, bitLength) => s256(m, bitLength);
export const sha3_512 = (m, bitLength) => s512(m, bitLength);
export const shake128 = (m, outBytes, bitLength) => x128(m, bitLength, outBytes);
export const shake256 = (m, outBytes, bitLength) => x256(m, bitLength, outBytes);
