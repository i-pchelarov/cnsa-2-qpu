import test from 'node:test'
import assert from 'node:assert/strict'
import {registry} from '../src/registry.ts'
import {capabilities} from '@cnsa-2-qpu/domain'
for(const {provider:p} of Object.values(registry))test(p.id, async()=>{
  const m=Uint8Array.of(1,2,3),iv=new Uint8Array(12),key=new Uint8Array(32)
  for(const hash of Object.values(p.hashes)){
    const state=await hash.stream()
    await state.update(m)
    assert.deepEqual(await state.digest(),await hash.digest(m))
  }
  const b=await p.aead.encrypt(key,iv,m,m)
  assert.deepEqual([...await p.aead.decrypt(key,iv,b,m)],[...m])
  const pair=await p.kem.keygen(),sender=await p.kem.sender(pair.publicKey)
  const sent=await sender.encapsulate()
  assert.deepEqual(await pair.decapsulate(sent.ciphertext),sent.sharedSecret)
  const signer=await p.signature.keygen()
  assert(await p.signature.verify(signer.publicKey,m,await signer.sign(m)))
  assert.equal(!!capabilities(p).LMS.length,p.id==='uuidna')
  if(p.lms){
    const l=await p.lms.disposableSigner()
    assert(await p.lms.verify(l.publicKey,m,await l.sign(m)))
    assert.equal(l.remaining(),31)
  }
})
