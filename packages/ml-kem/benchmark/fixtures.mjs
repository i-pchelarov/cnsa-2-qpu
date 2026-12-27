import {readFileSync,writeFileSync} from 'node:fs'
import {hash} from 'node:crypto'
import assert from 'node:assert/strict'
import {ML_KEM_1024 as kem} from '../dist/index.js'

export const bytes=h=>Uint8Array.fromHex(h)
const pins={keyGen:'1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713',
  encapDecap:'42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055'}
const nist=[]
for(const [kind,pin] of Object.entries(pins)){
  const file=readFileSync(new URL('../test/vectors/ML-KEM-'+kind+'-FIPS203.json',import.meta.url))
  assert.equal(hash('sha256',file),pin)
  for(const g of JSON.parse(file).testGroups.filter(g=>g.parameterSet==='ML-KEM-1024')){
    for(const t of g.tests) nist.push({...t,kind:g.function??kind,id:(g.function??kind)+'-'+t.tcId})
  }
}
assert.equal(nist.length,80)
const path=new URL('extra.json',import.meta.url)
if(import.meta.main){
  const extra=[],supplement={}
  for(let i=1;i<=20;i++){
    const {publicKey,secretKey}=kem.keygen()
    extra.push({id:'local-'+i,kind:'local',ek:publicKey.toHex(),dk:secretKey.toHex()})
  }
  for(const t of [...nist,...extra]){
    const dk=bytes(t.dk)
    if(t.c||!kem.checkSecretKey(dk))continue
    // Invalid public-key checks still contain a usable, unmodified private key.
    const pk=dk.slice(1536,3104)
    const s=kem.encapsulate(pk)
    supplement[t.id]={c:s.cipherText.toHex(),k:s.sharedSecret.toHex()}
  }
  writeFileSync(path,JSON.stringify({extra,supplement},null,2)+'\n',{flag:'wx'})
}
export function fixtures(){
  const {extra,supplement}=JSON.parse(readFileSync(path))
  assert.equal(extra.length,20)
  return [...nist,...extra].map(t=>({...t,...supplement[t.id]}))
}
