import { type HashName } from './hashes.ts';
import { type KeyPair } from './bytes.ts';
export type DsaLengths = {
    seed: 32;
    publicKey: number;
    secretKey: number;
    signature: number;
};
/** The pre-hashes HashML-DSA admits (FIPS 204 §5.4), by the names ACVP uses. */
export type PreHash = HashName;
/** context: at most 255 bytes; random: 32 bytes of rnd; deterministic: rnd = 0³²; preHash: sign PH(M) as HashML-DSA. */
export type SignOptions = {
    context?: Uint8Array;
    random?: Uint8Array;
    deterministic?: boolean;
    preHash?: PreHash;
};
export type VerifyOptions = {
    context?: Uint8Array;
    preHash?: PreHash;
};
export type DsaScheme = {
    readonly name: string;
    readonly lengths: DsaLengths;
    keygen(seed?: Uint8Array): KeyPair;
    sign(message: Uint8Array, secretKey: Uint8Array, options?: SignOptions): Uint8Array;
    /** Never throws: any malformed input is false. */
    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array, options?: VerifyOptions): boolean;
    /** Algorithm 7 on a formatted M′, or on μ itself when mu is true (the external-μ form). */
    signInternal(mPrime: Uint8Array, secretKey: Uint8Array, rnd: Uint8Array, mu?: boolean): Uint8Array;
    /** Algorithm 8 on a formatted M′, or on μ itself when mu is true; never throws. */
    verifyInternal(signature: Uint8Array, mPrime: Uint8Array, publicKey: Uint8Array, mu?: boolean): boolean;
};
export declare const ML_DSA_87: DsaScheme;
