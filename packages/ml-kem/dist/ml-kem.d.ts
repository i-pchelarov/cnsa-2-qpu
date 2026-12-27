import { type KeyPair } from './bytes.ts';
export type { KeyPair };
/** The lengths a parameter set fixes, in bytes. */
export type KemLengths = {
    seed: 64;
    publicKey: number;
    secretKey: number;
    cipherText: number;
    sharedSecret: 32;
    msg: 32;
};
export type KemScheme = {
    readonly name: string;
    readonly lengths: KemLengths;
    keygen(seed?: Uint8Array): KeyPair;
    encapsulate(publicKey: Uint8Array, m?: Uint8Array): {
        cipherText: Uint8Array;
        sharedSecret: Uint8Array;
    };
    decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
    /** FIPS 203 §7.2 modulus check: the 384k-byte prefix re-encodes to itself (every coefficient below q) and the length is exact. */
    checkPublicKey(publicKey: Uint8Array): boolean;
    /** FIPS 203 §7.3 hash check: the stored H(ek) is the hash of the stored ek, and the length is exact. */
    checkSecretKey(secretKey: Uint8Array): boolean;
};
export declare const ML_KEM_512: KemScheme;
export declare const ML_KEM_768: KemScheme;
export declare const ML_KEM_1024: KemScheme;
export declare const ML_KEM: {
    readonly 'ML-KEM-512': KemScheme;
    readonly 'ML-KEM-768': KemScheme;
    readonly 'ML-KEM-1024': KemScheme;
};
