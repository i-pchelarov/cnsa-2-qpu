export declare const sha256: (message: Uint8Array, bitLength?: number) => Uint8Array;
/** SHA-224 (FIPS 180-4 §6.3): SHA-256's compression from IV224, the digest its first 28 bytes; a pre-hash HashML-DSA admits. */
export declare const sha224: (message: Uint8Array, bitLength?: number) => Uint8Array;
/** A SHA-512-family hash fed in pieces: update(bytes) any number of times, then digest() once; for messages too large to hold (ACVP's LDT). */
export interface Sha512Stream {
    update(bytes: Uint8Array): Sha512Stream;
    digest(): Uint8Array;
}
export declare const sha512: (message: Uint8Array, bitLength?: number) => Uint8Array;
/** SHA-384, pure (FIPS 180-4 §6.5): SHA-512's compression from H384, the digest its first six words; CNSA 2.0's hash beside SHA-512. */
export declare const sha384: (message: Uint8Array, bitLength?: number) => Uint8Array;
/** SHA-512/224 and SHA-512/256 (FIPS 180-4 §6.6-7): the pre-hashes ML-DSA's HashML-DSA admits beside the CNSA hashes. */
export declare const sha512_224: (message: Uint8Array, bitLength?: number) => Uint8Array;
export declare const sha512_256: (message: Uint8Array, bitLength?: number) => Uint8Array;
export declare const sha512Stream: () => Sha512Stream;
export declare const sha384Stream: () => Sha512Stream;
export declare const sha512_224Stream: () => Sha512Stream;
export declare const sha512_256Stream: () => Sha512Stream;
export declare const sha3_224: (m: Uint8Array, bitLength?: number) => Uint8Array;
export declare const sha3_384: (m: Uint8Array, bitLength?: number) => Uint8Array;
/** The twelve approved hashes by their ACVP names, each over the first bitLength bits of its input. */
export type HashName = 'SHA2-224' | 'SHA2-256' | 'SHA2-384' | 'SHA2-512' | 'SHA2-512/224' | 'SHA2-512/256' | 'SHA3-224' | 'SHA3-256' | 'SHA3-384' | 'SHA3-512' | 'SHAKE-128' | 'SHAKE-256';
/** With the last arc of each OID 2.16.840.1.101.3.4.2.x; SHAKE128 at 256 bits and SHAKE256 at 512, as FIPS 186-5, 204 and 205 fix them. */
export declare const APPROVED_HASHES: Record<HashName, {
    oid: number;
    hash: (m: Uint8Array, bitLength?: number) => Uint8Array;
}>;
