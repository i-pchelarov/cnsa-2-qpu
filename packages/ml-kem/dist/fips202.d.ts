export declare const keccakF: (s: Uint32Array) => void;
export declare const SPONGES: ({
    rate: number;
    pad: number;
    name: "SHA3-224";
    capacity: 448;
    strength: 224;
    suffix: "01";
    bytes: 28;
} | {
    rate: number;
    pad: number;
    name: "SHA3-256";
    capacity: 512;
    strength: 256;
    suffix: "01";
    bytes: 32;
} | {
    rate: number;
    pad: number;
    name: "SHA3-384";
    capacity: 768;
    strength: 384;
    suffix: "01";
    bytes: 48;
} | {
    rate: number;
    pad: number;
    name: "SHA3-512";
    capacity: 1024;
    strength: 512;
    suffix: "01";
    bytes: 64;
} | {
    rate: number;
    pad: number;
    name: "SHAKE128";
    capacity: 256;
    strength: 128;
    suffix: "1111";
    bytes: null;
} | {
    rate: number;
    pad: number;
    name: "SHAKE256";
    capacity: 512;
    strength: 256;
    suffix: "1111";
    bytes: null;
})[];
export declare const s224: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>, s256: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>, s384: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>, s512: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>, x128: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>, x256: (m: Uint8Array, bitLength?: number, outBytes?: number) => Uint8Array<ArrayBufferLike>;
export declare const sha3_256: (m: Uint8Array, bitLength?: number) => Uint8Array;
export declare const sha3_512: (m: Uint8Array, bitLength?: number) => Uint8Array;
export declare const shake128: (m: Uint8Array, outBytes: number, bitLength?: number) => Uint8Array;
export declare const shake256: (m: Uint8Array, outBytes: number, bitLength?: number) => Uint8Array;
