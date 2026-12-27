/** A hash family of SP 800-208 §4 at output length n: SHA-256 truncated to n bytes, or SHAKE256 squeezed to n bytes. */
export type LmsFamily = 'SHA256' | 'SHAKE';
type OtsType = {
    name: string;
    family: LmsFamily;
    n: number;
    w: number;
    p: number;
    ls: number;
};
/** The LM-OTS parameter sets of RFC 8554 and SP 800-208 by typecode: family, n, the Winternitz width, the chain count and the checksum's left shift. */
export declare const LMOTS_TYPES: Readonly<Record<number, OtsType>>;
/** The LMS parameter sets of RFC 8554 and SP 800-208 by typecode: family, m and the tree height. */
export declare const LMS_TYPES: Readonly<Record<number, {
    name: string;
    family: LmsFamily;
    m: number;
    h: number;
}>>;
/** The LM-OTS public key K of one-time key q (RFC 8554 algorithm 1). */
export declare const otsPublicKey: (type: number, I: Uint8Array, q: number, seed: Uint8Array) => Uint8Array;
/** An LM-OTS signature of a message under one-time key q (RFC 8554 algorithm 3). */
export declare const otsSign: (type: number, I: Uint8Array, q: number, seed: Uint8Array, message: Uint8Array, C?: Uint8Array<ArrayBufferLike>) => Uint8Array;
/** The public key an LM-OTS signature implies for a message (RFC 8554 algorithm 4b), or null when it is malformed. */
export declare const otsCandidate: (signature: Uint8Array, I: Uint8Array, q: number, message: Uint8Array, expected?: number) => Uint8Array | null;
/** One LMS private key: its typecodes, its identifier I (16 bytes) and SEED (m bytes), as RFC 8554 Appendix A names them. */
export type LmsKey = {
    lmsType: number;
    otsType: number;
    I: Uint8Array;
    seed: Uint8Array;
};
/** The LMS public key: lmsType, otsType, I and the root T[1] (RFC 8554 section 5.3). */
export declare const lmsPublicKey: (k: LmsKey) => Uint8Array;
/** An LMS signature of a message with one-time key q, and the q the caller signs with next (RFC 8554 section 5.4.1). */
export declare const lmsSign: (k: LmsKey, q: number, message: Uint8Array, C?: Uint8Array) => {
    signature: Uint8Array;
    next: number;
};
/** Whether an LMS signature verifies a message under an LMS public key (RFC 8554 algorithm 6a). */
export declare const lmsVerify: (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => boolean;
/** The HSS public key of a chain of LMS keys: the level count and the top key's public key (RFC 8554 section 6.1). */
export declare const hssPublicKey: (levels: readonly LmsKey[]) => Uint8Array;
/** An HSS signature: each level signs the public key of the next with its one-time key, the last signs the message (RFC 8554 section 6.2).
 *  Each level's q is the caller's; a randomizer per level may be named, else it is derived from that level's seed. */
export declare const hssSign: (levels: readonly (LmsKey & {
    q: number;
    C?: Uint8Array;
})[], message: Uint8Array) => {
    signature: Uint8Array;
    next: number[];
};
/** Whether an HSS signature verifies a message under an HSS public key (RFC 8554 algorithm 6b). */
export declare const hssVerify: (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => boolean;
export {};
