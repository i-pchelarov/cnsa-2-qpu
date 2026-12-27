export const PROSE={
  quantumProcessingHashes_bitLength: "a bit length is a whole number no larger than eight bits for each byte of the message (textbook_aead_sizes)",
  quantumProcessingMlKem_hash: "secretKey fails the FIPS 203 hash check: the H(ek) it stores is not the hash of the ek it stores (textbook_pqc_standards_three)",
  quantumProcessingMlKem_length: "⟦0⟧ must be ⟦1⟧ bytes (textbook_pqc_standards_three)",
  quantumProcessingMlKem_modulus: "publicKey fails the FIPS 203 modulus check: a coefficient is at or above q = 3329 (textbook_pqc_standards_three)",
}
export const proseFill = (text: string, ...values: unknown[]): string => text.replace(/⟦(\d+)⟧/g, (_, i) => String(values[Number(i)]))
export const need = (what: string, bytes: Uint8Array, length: number) => { if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new RangeError(proseFill(PROSE.quantumProcessingMlKem_length, what, length)) }
