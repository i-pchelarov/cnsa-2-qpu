import assert from 'node:assert/strict'
import {timingSafeEqual as same} from 'node:crypto'
import {bytes,kemCases,cases} from './fixtures.mjs'

const changed=b=>{const out=Uint8Array.from(b);out[0]^=1;return out}
const random=n=>crypto.getRandomValues(new Uint8Array(n))
export async function check(rows,provider,algorithm,operation,run,fixture){
  const row={provider,algorithm,operation,fixture}
  rows.push(row)
  if(!run){row.status='UNSUPPORTED';row.reason='No adapter capability';return}
  try{
    const detail=await run()
    if(typeof detail==='string')row.coverage=detail
    row.status='PASS'
  }catch{
    row.status='FAIL'
    row.reason='Unexpected provider result or exception'
  }
}

async function checkKem({provider:p,vectors:v},t){
  const pk=bytes(t.ek),dk=bytes(t.dk)
  assert.equal(await v.checkPublic(pk),t.enc)
  assert.equal(await v.checkPrivate(dk),t.dec)
  if(t.kind==='keyGen'){
    const pair=await v.seededKeygen(bytes(t.d+t.z))
    assert(same(pair.publicKey,pk))
    if(pair.expanded)assert(same(pair.expanded,dk))
    return pair.expanded?'seeded public and expanded private keys':'seeded public key only'
  }
  if(t.kind.endsWith('KeyCheck'))return 'key acceptance or rejection'
  const receiver=await v.importExpanded(dk)
  assert(same(await receiver.decapsulate(bytes(t.c)),bytes(t.k)))
  if(t.kind==='decapsulation')return 'exact decapsulation'
  const actual=await (await p.kem.sender(pk)).encapsulate()
  assert(same(await receiver.decapsulate(actual.ciphertext),actual.sharedSecret))
  if(t.m&&v.deterministicEncapsulation){
    const fixed=await v.deterministicEncapsulation(pk,bytes(t.m))
    assert(same(fixed.ciphertext,bytes(t.c))&&same(fixed.sharedSecret,bytes(t.k)))
    return 'exact deterministic encapsulation and randomized agreement'
  }
  return 'saved ciphertext decapsulation and randomized agreement'
}

export async function correctness(adapters,selected){
  const rows=[]
  for(const adapter of adapters){
    const p=adapter.provider
    const test=(a,op,fn,id)=>check(rows,p.id,a,op,fn,id)
    if(selected.includes('ML-KEM-1024')){
      for(const t of kemCases)await test('ML-KEM-1024',t.kind,()=>checkKem(adapter,t),t.id)
      if(!adapter.vectors.deterministicEncapsulation)
        await test('ML-KEM-1024','deterministic encapsulation with supplied coins',null)
    }
    for(const t of cases){
      const a=t.bits?'SHA-'+t.bits:t.Key?'AES-256-GCM':t.source.startsWith('LMS')?'LMS':'ML-DSA-87'
      if(!selected.includes(a))continue
      if(t.bits)await test(a,'digest and stream',async()=>{
        const h=p.hashes[a],m=bytes(t.msg),s=await h.stream()
        await s.update(m)
        assert(same(await h.digest(m),bytes(t.md))&&same(await s.digest(),bytes(t.md)))
      },t.id)
      else if(t.Key)await test(a,'encrypt, decrypt and reject changed tag',async()=>{
        const k=bytes(t.Key),iv=bytes(t.IV),m=bytes(t.PT),aad=bytes(t.AAD)
        const box=await p.aead.encrypt(k,iv,m,aad)
        assert(same(box.ciphertext,bytes(t.CT))&&same(box.tag,bytes(t.Tag)))
        assert(same(m,await p.aead.decrypt(k,iv,box,aad)))
        assert.equal(await p.aead.decrypt(k,iv,{...box,tag:changed(box.tag)},aad),null)
      },t.id)
      else{
        const port=a==='LMS'?p.lms:p.signature
        await test(a,'verify',port&&asyncVerify, t.id)
        async function asyncVerify(){
          assert.equal(await port.verify(bytes(t.pk),bytes(t.message),bytes(t.signature),bytes(t.context??'')),t.testPassed)
        }
      }
    }
    for(const a of ['ML-DSA-87','LMS'])if(selected.includes(a)){
      const port=a==='LMS'?p.lms:p.signature
      await test(a,'fresh signature and altered message',port&& (async()=>{
        const signer=a==='LMS'?await port.disposableSigner():await port.keygen()
        const m=random(32),s=await signer.sign(m)
        assert(await port.verify(signer.publicKey,m,s))
        assert(!await port.verify(signer.publicKey,changed(m),s))
      }))
    }
  }
  return rows
}

export async function interoperability(adapters,selected){
  const rows=[],msg=random(257),aad=random(12)
  for(const {provider:a} of adapters)for(const {provider:b} of adapters){
    const label=a.id+' → '+b.id
    for(const name of selected){
      const test=(operation,fn)=>check(rows,label,name,operation,fn)
      if(a.hashes[name])await test('digest equality',async()=>{
        assert(same(await a.hashes[name].digest(msg),await b.hashes[name].digest(msg)))
      })
      if(name==='ML-KEM-1024')await test('sender → receiver',async()=>{
        const receiver=await b.kem.keygen(),sender=await a.kem.sender(receiver.publicKey)
        const out=await sender.encapsulate()
        assert(same(out.sharedSecret,await receiver.decapsulate(out.ciphertext)))
        assert(!same(out.sharedSecret,await receiver.decapsulate(changed(out.ciphertext))))
      })
      if(name==='AES-256-GCM')await test('encrypt → decrypt',async()=>{
        const key=random(32),iv=random(12),box=await a.aead.encrypt(key,iv,msg,aad)
        assert(same(await b.aead.decrypt(key,iv,box,aad),msg))
        assert.equal(await b.aead.decrypt(key,iv,box,changed(aad)),null)
      })
      if(name==='ML-DSA-87'||name==='LMS'){
        const lms=name==='LMS'
        await test('sign → verify',lms&&(!a.lms||!b.lms)?null:async()=>{
          const signer=lms?await a.lms.disposableSigner():await a.signature.keygen()
          const port=lms?b.lms:b.signature,ctx=lms?undefined:aad
          const sig=await signer.sign(msg,ctx)
          assert(await port.verify(signer.publicKey,msg,sig,ctx))
          assert(!await port.verify(signer.publicKey,changed(msg),sig,ctx))
        })
      }
    }
  }
  return rows
}
