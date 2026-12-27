export type KeyPair = {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
};
export declare const randomBytes: (n: number) => Uint8Array;
export declare const equalBytes: (a: Uint8Array, b: Uint8Array) => boolean;
export declare const concatBytes: (...a: Uint8Array[]) => Uint8Array;
