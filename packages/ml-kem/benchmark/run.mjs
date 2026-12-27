import {fixtures,bytes} from './fixtures.mjs'
import {ML_KEM_1024 as kem} from '../dist/index.js'
import {parseArgs} from 'node:util'
import {writeFileSync} from 'node:fs'
import {formatReport,summary} from './report.mjs'
import * as crypto from 'node:crypto'
import {cpus} from 'node:os'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

const {values:args}=parseArgs({options:{
  output:{type:'string',short:'o'},json:{type:'boolean'},rounds:{type:'string',default:'20'},help:{type:'boolean',short:'h'}
}})
if(args.help){
  console.log('Usage: node benchmark/run.mjs [--rounds 20] [--json] [-o FILE]')
  process.exit(0)
}
const rounds=Number(args.rounds)
assert(Number.isInteger(rounds)&&rounds>=1&&rounds<=1000,'Rounds must be an integer from 1 to 1000')

// RFC 9935 expanded-only ML-KEM-1024 private key in PKCS#8.
const prefix=Buffer.from('30820c78020100300b060960864801650304040304820c6404820c60','hex')
function importExpanded(hex){
  assert.equal(hex.length,6336)
  return crypto.createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([prefix,Buffer.from(hex,'hex')])})
}
const same=(a,b)=>assert(crypto.timingSafeEqual(a,b),'ML-KEM output mismatch')
const rawPublic=key=>crypto.createPublicKey({key:Buffer.from(key),format:'raw-public',asymmetricKeyType:'ml-kem-1024'})
const groups={encapsulate:[],decapsulate:[]}
const rows=fixtures().map(t=>{
  const pk=bytes(t.ek), sk=bytes(t.dk)
  const enc=!(t.kind==='encapsulationKeyCheck'&&!t.testPassed)
  const dec=!(t.kind==='decapsulationKeyCheck'&&!t.testPassed)
  assert.equal(kem.checkPublicKey(pk),enc)
  assert.equal(kem.checkSecretKey(sk),dec)
  if(!enc)assert.throws(()=>rawPublic(pk))
  if(!dec)assert.throws(()=>importExpanded(t.dk))
  if(t.kind==='keyGen'){
    const seed=bytes(t.d+t.z)
    const pair=kem.keygen(seed)
    same(pair.publicKey,pk);same(pair.secretKey,sk)
    const native=crypto.createPrivateKey({key:Buffer.from(seed),format:'raw-seed',asymmetricKeyType:'ml-kem-1024'})
    same(crypto.createPublicKey(native).export({format:'raw-public'}),pk)
  }
  if(t.m){
    const s=kem.encapsulate(pk,bytes(t.m))
    same(s.cipherText,bytes(t.c));same(s.sharedSecret,bytes(t.k))
  }
  const priv=dec?importExpanded(t.dk):null
  if(enc){
    const pub=rawPublic(pk)
    const pair={id:t.id,node:()=>crypto.encapsulate(pub),uuidna:()=>kem.encapsulate(pk)}
    if(priv){
      const a=pair.node(),b=pair.uuidna()
      same(a.sharedKey,kem.decapsulate(a.ciphertext,sk))
      same(b.sharedSecret,crypto.decapsulate(priv,b.cipherText))
    }
    groups.encapsulate.push(pair)
  }
  if(dec){
    const ct=bytes(t.c)
    const pair={id:t.id,node:()=>crypto.decapsulate(priv,ct),uuidna:()=>kem.decapsulate(ct,sk)}
    for(const fn of [pair.node,pair.uuidna])same(fn(),bytes(t.k))
    groups.decapsulate.push(pair)
  }
  return {id:t.id,enc,dec}
})
const report={algorithm:"ML-KEM-1024",unit:"µs",rounds,warmup:200,date:new Date().toISOString(),node:process.version,openssl:process.versions.openssl,cpu:cpus()[0].model,
  fixtureHash:crypto.hash('sha256',readFileSync(new URL('extra.json',import.meta.url))),rows,results:{}}

let sink
for(const [op,pairs] of Object.entries(groups)){
  assert.equal(pairs.length,95)
  const samples={node:[],uuidna:[]}
  const order=[['node','uuidna'],['uuidna','node']]
  for(let i=0;i<report.warmup;i++)for(const key of order[i%2])sink=pairs[i%pairs.length][key]()
  for(let r=0;r<rounds;r++)for(const [i,pair] of pairs.entries()){
    for(const key of order[(r+i)%2]){
      const fn=pair[key],start=process.hrtime.bigint()
      sink=fn()
      const elapsed=process.hrtime.bigint()-start
      samples[key].push(Number(elapsed)/1000)
    }
  }
  assert(sink)
  report.results[op]={node:summary(samples.node),uuidna:summary(samples.uuidna)}
}
const text=args.json?JSON.stringify(report):formatReport(report)
if(args.output!==undefined)writeFileSync(args.output,text+'\n',{flag:'wx'})
else console.log(text)
