import type { Adapter, Bytes, HashProvider, Receiver } from '@cnsa-2-qpu/domain'

type Pair = {publicKey: Bytes; secretKey: Bytes}
type Scheme = {
  keygen(seed?: Bytes): Pair
  encapsulate(pk: Bytes, coins?: Bytes): {cipherText: Bytes; sharedSecret: Bytes}
  decapsulate(ct: Bytes, sk: Bytes): Bytes
}
type Dsa = {
  keygen(): Pair
  sign(m: Bytes, sk: Bytes, options: {context?:Bytes}): Bytes
  verify(s: Bytes, m: Bytes, pk: Bytes, options: {context?:Bytes}): boolean
}
export function digest(hash: (m: Bytes)=>Bytes, init: ()=>{update(m:Bytes):unknown;digest():Bytes}): HashProvider {
  return {
    async digest(m){return hash(m)},
    async stream(){
      const state=init()
      return {async update(m){state.update(m)}, async digest(){return state.digest()}}
    }
  }
}
export function portable(k: Scheme, d: Dsa, checks: Pick<Adapter['vectors'],'checkPublic'|'checkPrivate'>){
  function receiver(secret: Bytes, publicKey: Bytes): Receiver {
    return {publicKey, async decapsulate(ct){return k.decapsulate(ct,secret)}}
  }
  function send(pk: Bytes, coins?: Bytes){
    const {cipherText,sharedSecret}=k.encapsulate(pk,coins)
    return {ciphertext:cipherText,sharedSecret}
  }
  const vectors: Adapter['vectors']={
    ...checks,
    async seededKeygen(seed){
      const pair=k.keygen(seed)
      return {publicKey:pair.publicKey,expanded:pair.secretKey}
    },
    async importExpanded(sk){
      if(!await checks.checkPrivate(sk))throw Error('Invalid expanded key')
      return receiver(sk,sk.slice(1536,3104))
    },
    async deterministicEncapsulation(pk,coins){return send(pk,coins)}
  }
  const kem: Adapter['provider']['kem']={
    async keygen(){const pair=k.keygen();return receiver(pair.secretKey,pair.publicKey)},
    async sender(pk){return {async encapsulate(){return send(pk)}}}
  }
  const signature: Adapter['provider']['signature']={
    async keygen(){
      const pair=d.keygen()
      return {publicKey:pair.publicKey,async sign(m,context){return d.sign(m,pair.secretKey,{context})}}
    },
    async verify(pk,m,s,context){return d.verify(s,m,pk,{context})}
  }
  return {kem,signature,vectors}
}
export function sizes(key:Bytes,iv:Bytes){
  if(key.length!==32 || iv.length!==12)throw RangeError('AES-256-GCM expects 32-byte key and 12-byte IV')
}
