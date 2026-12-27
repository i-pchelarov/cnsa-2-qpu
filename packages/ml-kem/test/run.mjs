import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {ML_KEM} from '@cnsa-2-qpu/ml-kem/fips203'
import * as direct from '@cnsa-2-qpu/ml-kem/ml-kem'
const pins={
  keyGen:'1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713',
  encapDecap:'42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055'
}
const groups=[]
for(const [name,sha] of Object.entries(pins)){
  const raw=readFileSync(new URL('./vectors/ML-KEM-'+name+'-FIPS203.json',import.meta.url))
  assert.equal(createHash('sha256').update(raw).digest('hex'),sha)
  for(const g of JSON.parse(raw).testGroups) groups.push({...g,kind:g.function??name})
}
const bytes=hex=>Uint8Array.fromHex(hex)
function equal(actual,expected){assert(actual.toHex()===expected.toLowerCase(),'Vector mismatch')}
function verify(k,kind,t){
  switch(kind){
    case 'keyGen':{
      const keys=k.keygen(bytes(t.d+t.z))
      equal(keys.publicKey,t.ek)
      equal(keys.secretKey,t.dk)
      break
    }
    case 'encapsulation':{
      const sent=k.encapsulate(bytes(t.ek),bytes(t.m))
      equal(sent.cipherText,t.c)
      equal(sent.sharedSecret,t.k)
      break
    }
    case 'decapsulation':equal(k.decapsulate(bytes(t.c),bytes(t.dk)),t.k);break
    case 'decapsulationKeyCheck':assert.equal(k.checkSecretKey(bytes(t.dk)),t.testPassed);break
    case 'encapsulationKeyCheck':assert.equal(k.checkPublicKey(bytes(t.ek)),t.testPassed);break
    default:throw Error('Unknown group '+kind)
  }
}

for(const [name,k] of Object.entries(ML_KEM)){
  assert.equal(k,direct[name.replaceAll('-','_')])
  let count=0
  for(const g of groups.filter(g=>g.parameterSet===name)){
    for(const t of g.tests){
      try{verify(k,g.kind,t)}catch(cause){throw Error(name+' '+g.kind+' tc'+t.tcId,{cause})}
      count++
    }
  }
  assert.equal(count,80)
  const pair=k.keygen(), sent=k.encapsulate(pair.publicKey)
  assert.deepEqual(k.decapsulate(sent.cipherText,pair.secretKey),sent.sharedSecret)
  assert.throws(()=>k.keygen(new Uint8Array(63)),RangeError)
  assert.throws(()=>k.encapsulate(new Uint8Array(1)),RangeError)
  assert.throws(()=>k.decapsulate(new Uint8Array(1),pair.secretKey),RangeError)
  console.log('PASS',name,count,'ACVP cases, round trip and length checks')
}
assert.equal(Object.keys(ML_KEM).length,3)
