import { messages as PROSE } from "./messages.js";
import { proseFill } from "./diagnostics.js";
import { equalBytes } from "./bytes.js";
/** AES-256-GCM (FIPS 197 + NIST SP 800-38D), pure: the S-box derived in GF(2^8) (multiplicative inverse + affine, never a copied table), the key schedule, the block cipher, and GCM (CTR + GHASH in GF(2^128)); authenticated symmetric encryption, KAT-verified. */
const gmul8 = (a, b) => { let p = 0; for (let i = 0; i < 8; i++) {
    if (b & 1)
        p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi)
        a ^= 0x1b;
    b >>= 1;
} return p & 0xff; };
const AES_INV = (() => { const inv = new Uint8Array(256); for (let i = 1; i < 256; i++)
    for (let j = 1; j < 256; j++)
        if (gmul8(i, j) === 1) {
            inv[i] = j;
            break;
        } return inv; })();
const AES_SBOX = (() => { const s = new Uint8Array(256); for (let i = 0; i < 256; i++) {
    const x = AES_INV[i];
    let r = x;
    for (let k = 1; k < 5; k++)
        r ^= ((x << k) | (x >> (8 - k))) & 0xff;
    s[i] = r ^ 0x63;
} return s; })();
/** FIPS 197 §5.2: the round keys of a 16-, 24- or 32-byte key (AES-128, -192, -256: Nk 4, 6, 8 words, Nr = Nk + 6 rounds). */
const aesExpandKey = (key) => {
    if (key.length !== 16 && key.length !== 24 && key.length !== 32)
        throw new RangeError(proseFill(PROSE.quantumProcessingHashes_aesKey, key.length));
    const Nk = key.length / 4, Nr = Nk + 6, w = [];
    for (let i = 0; i < Nk; i++)
        w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    let rcon = 1;
    for (let i = Nk; i < 4 * (Nr + 1); i++) {
        let t = [...w[i - 1]];
        if (i % Nk === 0) {
            t = [t[1], t[2], t[3], t[0]].map((b) => AES_SBOX[b]);
            t[0] ^= rcon;
            rcon = gmul8(rcon, 2);
        }
        else if (Nk > 6 && i % Nk === 4)
            t = t.map((b) => AES_SBOX[b]);
        w.push(w[i - Nk].map((b, j) => b ^ t[j]));
    }
    const rk = [];
    for (let r = 0; r <= Nr; r++) {
        const b = new Uint8Array(16);
        for (let c = 0; c < 4; c++)
            for (let j = 0; j < 4; j++)
                b[c * 4 + j] = w[r * 4 + c][j];
        rk.push(b);
    }
    return rk;
};
const aesEncBlock = (rk, input) => {
    let s = Uint8Array.from(input);
    for (let i = 0; i < 16; i++)
        s[i] ^= rk[0][i];
    const Nr = rk.length - 1;
    for (let round = 1; round <= Nr; round++) {
        const sub = new Uint8Array(16);
        for (let i = 0; i < 16; i++)
            sub[i] = AES_SBOX[s[i]];
        const sh = new Uint8Array(16);
        for (let r = 0; r < 4; r++)
            for (let c = 0; c < 4; c++)
                sh[c * 4 + r] = sub[((c + r) % 4) * 4 + r];
        if (round < Nr) {
            const m = new Uint8Array(16);
            for (let c = 0; c < 4; c++) {
                const a0 = sh[c * 4], a1 = sh[c * 4 + 1], a2 = sh[c * 4 + 2], a3 = sh[c * 4 + 3];
                m[c * 4] = gmul8(a0, 2) ^ gmul8(a1, 3) ^ a2 ^ a3;
                m[c * 4 + 1] = a0 ^ gmul8(a1, 2) ^ gmul8(a2, 3) ^ a3;
                m[c * 4 + 2] = a0 ^ a1 ^ gmul8(a2, 2) ^ gmul8(a3, 3);
                m[c * 4 + 3] = gmul8(a0, 3) ^ a1 ^ a2 ^ gmul8(a3, 2);
            }
            s = m;
        }
        else
            s = sh;
        for (let i = 0; i < 16; i++)
            s[i] ^= rk[round][i];
    }
    return s;
};
const gmul128 = (x, y) => {
    const z = new Uint8Array(16), v = Uint8Array.from(y);
    for (let i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1)
            for (let j = 0; j < 16; j++)
                z[j] ^= v[j];
        const lsb = v[15] & 1;
        for (let j = 15; j > 0; j--)
            v[j] = ((v[j] >> 1) | ((v[j - 1] & 1) << 7)) & 0xff;
        v[0] = v[0] >> 1;
        if (lsb)
            v[0] ^= 0xe1;
    }
    return z;
};
const ghash = (h, data) => { let y = new Uint8Array(16); for (let off = 0; off < data.length; off += 16) {
    const blk = new Uint8Array(16);
    blk.set(data.subarray(off, off + 16));
    for (let j = 0; j < 16; j++)
        y[j] ^= blk[j];
    y = gmul128(y, h);
} return y; };
/** The two halves of GCM both directions share, under the key and the IV: the counter-mode keystream XORed over the input, and the tag GHASH(aad ‖ ct ‖ lengths) ⊕ E(J0). */
const pad16 = (n) => (16 - (n % 16)) % 16;
/** SP 800-38D §7.1: J0 is IV ‖ 0³¹ ‖ 1 for a 96-bit IV, otherwise GHASH(IV ‖ 0-pad ‖ 0⁶⁴ ‖ [len(IV)]₆₄); the IV is at least one byte. */
const gcm = (key, iv) => {
    if (iv.length < 1)
        throw new RangeError(PROSE.quantumProcessingHashes_gcmIv);
    const rk = aesExpandKey(key), h = aesEncBlock(rk, new Uint8Array(16));
    let j0 = new Uint8Array(16);
    if (iv.length === 12) {
        j0.set(iv);
        j0[15] = 1;
    }
    else {
        const g = new Uint8Array(iv.length + pad16(iv.length) + 16);
        g.set(iv);
        new DataView(g.buffer).setBigUint64(g.length - 8, BigInt(iv.length) * 8n);
        j0 = ghash(h, g);
    }
    const ctr = (input) => { const out = new Uint8Array(input.length), c = Uint8Array.from(j0); for (let off = 0; off < input.length; off += 16) {
        for (let i = 15; i >= 12; i--) {
            c[i] = (c[i] + 1) & 0xff;
            if (c[i])
                break;
        }
        const ks = aesEncBlock(rk, c);
        for (let i = 0; i < 16 && off + i < input.length; i++)
            out[off + i] = input[off + i] ^ ks[i];
    } return out; };
    const tag = (aad, ct) => {
        const g = new Uint8Array(aad.length + pad16(aad.length) + ct.length + pad16(ct.length) + 16), p = g.length - 16;
        g.set(aad, 0);
        g.set(ct, aad.length + pad16(aad.length));
        new DataView(g.buffer).setBigUint64(p, BigInt(aad.length * 8));
        new DataView(g.buffer).setBigUint64(p + 8, BigInt(ct.length * 8));
        const s = ghash(h, g), ej0 = aesEncBlock(rk, j0);
        return s.map((x, i) => x ^ ej0[i]);
    };
    return { ctr, tag };
};
/** SP 800-38D §5.2.1.2: the tag lengths GCM admits, in bytes (128, 120, 112, 104, 96 bits, and 64 or 32 for the uses its Appendix C allows). */
const GCM_TAG_BYTES = new Set([16, 15, 14, 13, 12, 8, 4]);
/** AES-GCM encrypt with any AES key size, any IV length and an admitted tag length (16 bytes unless asked). */
export const aesGcmEncrypt = (key, iv, plaintext, aad = new Uint8Array(0), tagBytes = 16) => {
    if (!GCM_TAG_BYTES.has(tagBytes))
        throw new RangeError(proseFill(PROSE.quantumProcessingHashes_gcmTag, tagBytes));
    const box = gcm(key, iv), ct = box.ctr(plaintext);
    return { ciphertext: ct, tag: box.tag(aad, ct).subarray(0, tagBytes) };
};
/** AES-GCM decrypt: the tag recomputed to the given tag's length and compared in constant time before any plaintext is returned; a forged,
 *  altered or wrong-length tag yields null, never plaintext. */
export const aesGcmDecrypt = (key, iv, ciphertext, tag, aad = new Uint8Array(0)) => {
    if (!GCM_TAG_BYTES.has(tag.length))
        return null;
    const box = gcm(key, iv);
    return equalBytes(box.tag(aad, ciphertext).subarray(0, tag.length), tag) ? box.ctr(ciphertext) : null;
};
/** AES-256-GCM as CNSA 2.0 fixes it: a 32-byte key, a 12-byte IV and a 16-byte tag; anything else is refused. */
export const aes256gcmEncrypt = (key, iv, plaintext, aad = new Uint8Array(0)) => {
    if (key.length !== 32)
        throw new Error('AES-256-GCM key is 32 bytes');
    if (iv.length !== 12)
        throw new Error('AES-256-GCM iv is 12 bytes');
    return aesGcmEncrypt(key, iv, plaintext, aad, 16);
};
/** AES-256-GCM decrypt: the inverse — the tag recomputed and compared in constant time before any plaintext is returned, so a forged or altered ciphertext yields null, never plaintext. */
export const aes256gcmDecrypt = (key, iv, ciphertext, tag, aad = new Uint8Array(0)) => {
    if (key.length !== 32)
        throw new Error('AES-256-GCM key is 32 bytes');
    if (iv.length !== 12)
        throw new Error('AES-256-GCM iv is 12 bytes');
    return tag.length === 16 ? aesGcmDecrypt(key, iv, ciphertext, tag, aad) : null;
};
