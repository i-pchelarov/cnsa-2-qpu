export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
export const equalBytes = (a, b) => { if (a.length !== b.length)
    return false; let d = 0; for (let i = 0; i < a.length; i += 1)
    d |= a[i] ^ b[i]; return d === 0; };
export const concatBytes = (...a) => { const n = a.reduce((s, x) => s + x.length, 0), o = new Uint8Array(n); let p = 0; for (const x of a) {
    o.set(x, p);
    p += x.length;
} return o; };
