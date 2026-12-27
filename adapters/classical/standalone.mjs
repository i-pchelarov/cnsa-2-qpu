import {ml_kem1024 as n} from '@noble/post-quantum/ml-kem.js'
import {ml_dsa87 as d} from '@noble/post-quantum/ml-dsa.js'
import {ML_KEM_1024 as q, ML_DSA_87 as s} from '../../packages/ml-kem/dist/index.js'
import assert from 'node:assert/strict'
for(let i=0;i<4;i++){
 const seed=Uint8Array.from({length:64},(_,j)=>i+j),m=seed.slice(32)
 const a=q.keygen(seed),b=n.keygen(seed)
 assert.deepEqual(a.publicKey,b.publicKey);assert.deepEqual(a.secretKey,b.secretKey)
 const x=q.encapsulate(a.publicKey,m),y=n.encapsulate(b.publicKey,m)
 assert.deepEqual(x.cipherText,y.cipherText);assert.deepEqual(x.sharedSecret,y.sharedSecret)
 assert.deepEqual(n.decapsulate(x.cipherText,b.secretKey),x.sharedSecret)
 assert.deepEqual(q.decapsulate(y.cipherText,a.secretKey),y.sharedSecret)
 const c=s.keygen(m),e=d.keygen(m)
 assert.deepEqual(c.publicKey,e.publicKey);assert.deepEqual(c.secretKey,e.secretKey)
 const u=s.sign(seed,c.secretKey,{deterministic:true}),v=d.sign(seed,e.secretKey,{extraEntropy:false})
 assert.deepEqual(u,v);assert(d.verify(u,seed,e.publicKey)&&s.verify(v,seed,c.publicKey))
 console.log('PASS ML-KEM-1024 and ML-DSA-87, test',i+1)
}
