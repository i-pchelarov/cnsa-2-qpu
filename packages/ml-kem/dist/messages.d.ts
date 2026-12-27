export declare const messages: {
    readonly quantumProcessingCryptoLms_lmsType: "LMS typecode ⟦0⟧ is not one of RFC 8554's table 2 (textbook_sha256_fips_180_4)";
    readonly quantumProcessingCryptoLms_otsType: "LM-OTS typecode ⟦0⟧ is not one of RFC 8554's table 1 (textbook_sha256_fips_180_4)";
    readonly quantumProcessingCryptoLms_spent: "one-time key ⟦0⟧ is outside 0 to ⟦1⟧: the key is spent, and a stateful signature never signs twice with one one-time key (textbook_sha256_fips_180_4)";
    readonly quantumProcessingHashes_aesKey: "an AES key is 16, 24 or 32 bytes (AES-128, AES-192, AES-256), not ⟦0⟧ (textbook_aead_sizes)";
    readonly quantumProcessingHashes_bitLength: "a bit length is a whole number no larger than eight bits for each byte of the message (textbook_aead_sizes)";
    readonly quantumProcessingHashes_gcmIv: "a GCM IV is at least one byte (textbook_aead_sizes)";
    readonly quantumProcessingHashes_gcmTag: "a GCM tag is 16, 15, 14, 13, 12, 8 or 4 bytes, as NIST SP 800-38D admits, not ⟦0⟧ (textbook_aead_sizes)";
    readonly quantumProcessingHashes_streamDone: "a SHA-512 stream is finished once digested: it takes no more bytes and gives no second digest (textbook_hash_bits)";
    readonly quantumProcessingMlDsa_context: "an ML-DSA context must be at most 255 bytes, not ⟦0⟧ (textbook_ml_dsa_fips_204)";
    readonly quantumProcessingMlDsa_deterministic: "deterministic signing takes no random: its rnd is 32 zero bytes (textbook_ml_dsa_fips_204)";
    readonly quantumProcessingMlDsa_length: "⟦0⟧ must be ⟦1⟧ bytes (textbook_ml_dsa_fips_204)";
    readonly quantumProcessingMlDsa_preHash: "⟦0⟧ is not one of the twelve pre-hashes HashML-DSA admits (textbook_ml_dsa_fips_204)";
};
