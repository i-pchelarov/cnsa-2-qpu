export type Bytes = Uint8Array
export type Id = 'uuidna' | 'openssl' | 'noble'
export const algorithms = ['SHA-384','SHA-512','AES-256-GCM','ML-KEM-1024','ML-DSA-87','LMS'] as const
export type Algorithm = typeof algorithms[number]
export type Status = 'PASS' | 'FAIL' | 'UNSUPPORTED' | 'SKIPPED'
export interface Observation {
  algorithm: Algorithm
  provider: string
  operation: string
  status: Status
  reason?: string
}
export interface DigestStream {
  update(input: Bytes): Promise<void>
  digest(): Promise<Bytes>
}
export interface HashProvider {
  digest(input: Bytes): Promise<Bytes>
  stream(): Promise<DigestStream>
}
export interface Box { ciphertext: Bytes; tag: Bytes }
export interface AeadProvider {
  encrypt(key: Bytes, iv: Bytes, data: Bytes, aad: Bytes): Promise<Box>
  decrypt(key: Bytes, iv: Bytes, box: Box, aad: Bytes): Promise<Bytes | null>
}
export interface Encapsulation { ciphertext: Bytes; sharedSecret: Bytes }
// Private operations live on handles. No generic private key export is needed.
export interface Receiver {
  publicKey: Bytes
  decapsulate(ciphertext: Bytes): Promise<Bytes>
}
export interface Sender { encapsulate(): Promise<Encapsulation> }
export interface KemProvider {
  keygen(): Promise<Receiver>
  sender(publicKey: Bytes): Promise<Sender>
}
export interface Signer {
  publicKey: Bytes
  sign(message: Bytes, context?: Bytes): Promise<Bytes>
}
export interface SignatureProvider {
  keygen(): Promise<Signer>
  verify(pk: Bytes, message: Bytes, signature: Bytes, context?: Bytes): Promise<boolean>
}
export interface StatefulSignatureProvider {
  disposableSigner(): Promise<{publicKey: Bytes; remaining(): number; sign(message: Bytes): Promise<Bytes>}>
  verify(pk: Bytes, message: Bytes, signature: Bytes): Promise<boolean>
}
export interface Provider {
  id: Id
  hashes: Record<'SHA-384'|'SHA-512', HashProvider>
  aead: AeadProvider
  kem: KemProvider
  signature: SignatureProvider
  lms?: StatefulSignatureProvider
}
export interface VectorHooks {
  seededKeygen(seed: Bytes): Promise<{publicKey: Bytes; expanded?: Bytes}>
  importExpanded(key: Bytes): Promise<Receiver>
  deterministicEncapsulation?(pk: Bytes, coins: Bytes): Promise<Encapsulation>
  checkPublic(pk: Bytes): Promise<boolean>
  checkPrivate(sk: Bytes): Promise<boolean>
}
export interface Adapter { provider: Provider; vectors: VectorHooks }
export function capabilities(p: Provider) {
  return {
    'SHA-384':['digest','stream'], 'SHA-512':['digest','stream'],
    'AES-256-GCM':['encrypt','decrypt'], 'ML-KEM-1024':['keygen','encapsulate','decapsulate'],
    'ML-DSA-87':['keygen','sign','verify'], LMS:p.lms?['sign','verify']:[]
  }
}
