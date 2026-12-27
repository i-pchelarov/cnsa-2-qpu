/** AES-GCM encrypt with any AES key size, any IV length and an admitted tag length (16 bytes unless asked). */
export declare const aesGcmEncrypt: (key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array, tagBytes?: number) => {
    ciphertext: Uint8Array;
    tag: Uint8Array;
};
/** AES-GCM decrypt: the tag recomputed to the given tag's length and compared in constant time before any plaintext is returned; a forged,
 *  altered or wrong-length tag yields null, never plaintext. */
export declare const aesGcmDecrypt: (key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, tag: Uint8Array, aad?: Uint8Array) => Uint8Array | null;
/** AES-256-GCM as CNSA 2.0 fixes it: a 32-byte key, a 12-byte IV and a 16-byte tag; anything else is refused. */
export declare const aes256gcmEncrypt: (key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array) => {
    ciphertext: Uint8Array;
    tag: Uint8Array;
};
/** AES-256-GCM decrypt: the inverse — the tag recomputed and compared in constant time before any plaintext is returned, so a forged or altered ciphertext yields null, never plaintext. */
export declare const aes256gcmDecrypt: (key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, tag: Uint8Array, aad?: Uint8Array) => Uint8Array | null;
