import assert from 'node:assert/strict'
import * as native from 'node:crypto'
import * as api from '@cnsa-2-qpu/ml-kem/node'
import * as suite from '@cnsa-2-qpu/ml-kem/cnsa'
import vectors from './vectors/cnsa.json' with {type:'json'}

for(const [name,value] of Object.entries(suite))assert.equal(api[name],value)
assert(process.permission&&!process.permission.has('net'))
process.permission.drop('fs.read')
assert(!process.permission.has('fs.read',import.meta.filename))
const bytes=x=>Uint8Array.fromHex(x)
const rand=n=>crypto.getRandomValues(new Uint8Array(n))
const msg=rand(267),aad=rand(19)
const cases=prefix=>vectors.cases.filter(t=>t.source.startsWith(prefix))
for(const bits of [384,512]){
  const hash=api['sha'+bits],stream=api['sha'+bits+'Stream']
  const tests=cases('SHA'+bits)
  assert.equal(tests.length,3)
  for(const t of tests)assert.equal(hash(bytes(t.msg)).toHex(),t.md)
  const expected=native.hash('sha'+bits,msg)
  assert.equal(hash(msg).toHex(),expected)
  assert.equal(stream().update(msg.slice(0,127)).update(msg.slice(127)).digest().toHex(),expected)
  console.log('PASS SHA-'+bits,'3 NIST cases and streaming comparison')
}

assert.equal(cases('gcm').length,2)
for(const v of cases('gcm')){
  const {ciphertext,tag}=api.aes256gcmEncrypt(bytes(v.Key),bytes(v.IV),bytes(v.PT),bytes(v.AAD))
  assert.equal(ciphertext.toHex(),v.CT.toLowerCase())
  assert.equal(tag.toHex(),v.Tag.toLowerCase())
  assert.deepEqual(api.aes256gcmDecrypt(bytes(v.Key),bytes(v.IV),ciphertext,tag,bytes(v.AAD)),bytes(v.PT))
}
const key=rand(32),iv=rand(12)
const box=api.aes256gcmEncrypt(key,iv,msg,aad)
const cipher=native.createCipheriv('aes-256-gcm',key,iv)
cipher.setAAD(aad)
assert.equal(Buffer.concat([cipher.update(msg),cipher.final()]).toString('hex'),box.ciphertext.toHex())
assert.equal(cipher.getAuthTag().toString('hex'),box.tag.toHex())
assert.deepEqual(api.aes256gcmDecrypt(key,iv,box.ciphertext,box.tag,aad),msg)
box.tag[0]^=1
assert.equal(api.aes256gcmDecrypt(key,iv,box.ciphertext,box.tag,aad),null)
assert.throws(()=>api.aes256gcmEncrypt(key.slice(1),iv,msg))
assert.throws(()=>api.aes256gcmEncrypt(key,iv.slice(1),msg))
console.log('PASS AES-256-GCM 2 NIST cases, Node AAD comparison and invalid inputs')

const publicKey=(key,asymmetricKeyType)=>native.createPublicKey({key:Buffer.from(key),format:'raw-public',asymmetricKeyType})
const kem=api.ML_KEM_1024,pair=kem.keygen()
const sent=native.encapsulate(publicKey(pair.publicKey,'ml-kem-1024'))
assert(native.timingSafeEqual(kem.decapsulate(sent.ciphertext,pair.secretKey),sent.sharedKey))
console.log('PASS ML-KEM-1024 Node encapsulation and UUIDNA decapsulation')

const dsa=api.ML_DSA_87
assert.equal(cases('ML-DSA').length,2)
for(const t of cases('ML-DSA')){
  assert.equal(dsa.verify(bytes(t.signature),bytes(t.message),bytes(t.pk),{context:bytes(t.context)}),t.testPassed)
}
const context=rand(8),signer=dsa.keygen()
const sig=dsa.sign(msg,signer.secretKey,{context})
assert(native.verify(null,msg,{key:publicKey(signer.publicKey,'ml-dsa-87'),context},sig))
assert(!dsa.verify(sig,msg,signer.publicKey))
const other=native.generateKeyPairSync('ml-dsa-87')
const nativeSig=native.sign(null,msg,{key:other.privateKey,context})
assert(dsa.verify(nativeSig,msg,other.publicKey.export({format:'raw-public'}),{context}))
console.log('PASS ML-DSA-87 2 NIST cases and signatures in both directions')

assert.equal(cases('LMS').length,4)
for(const t of cases('LMS'))assert.equal(api.lmsVerify(bytes(t.pk),bytes(t.message),bytes(t.signature)),t.testPassed)
// Disposable keys for a single signing operation. Never reuse a leaf.
const makeKey=()=>({lmsType:10,otsType:5,I:rand(16),seed:rand(24)})
const lms=makeKey(),pk=api.lmsPublicKey(lms)
const signed=api.lmsSign(lms,0,msg)
assert.equal(signed.next,1)
assert(api.lmsVerify(pk,msg,signed.signature))
assert(!api.lmsVerify(pk,msg.slice(1),signed.signature))
assert.throws(()=>api.lmsSign(lms,32,msg))
console.log('PASS LMS 4 NIST cases, signing, altered message and exhaustion')
const t=vectors.hss
assert(api.hssVerify(bytes(t.publicKey),new TextEncoder().encode(t.message),bytes(t.signature)))
const levels=[{...makeKey(),q:0},{...makeKey(),q:0}]
const hss=api.hssSign(levels,msg)
assert(api.hssVerify(api.hssPublicKey(levels),msg,hss.signature))
console.log('PASS HSS RFC 8554 case 1 and two-level signing')
