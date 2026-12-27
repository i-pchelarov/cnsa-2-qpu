import {randomBytes} from 'node:crypto'
import {bytes,kemCases,cases} from './fixtures.mjs'
import {correctness} from './checks.mjs'
import assert from 'node:assert/strict'

export function stats(us){
  const v=us.toSorted((a,b)=>a-b),n=v.length
  assert(n&&v.every(x=>Number.isFinite(x)&&x>=0))
  const mean=v.reduce((s,x)=>s+x,0)/n
  const bins={}
  for(const x of v){
    const high=2**Math.max(0,Math.floor(Math.log2(x))+1)
    bins[high]=(bins[high]??0)+1
  }
  return {n,mean,median:(v[Math.floor((n-1)/2)]+v[Math.floor(n/2)])/2,
    min:v[0],max:v.at(-1),sd:Math.sqrt(v.reduce((s,x)=>s+(x-mean)**2,0)/n),
    p95:v[Math.ceil(n*.95)-1],p99:v[Math.ceil(n*.99)-1],bins,us}
}

const operations={
  'SHA-384':['digest'],'SHA-512':['digest'],'AES-256-GCM':['encrypt','decrypt'],
  'ML-KEM-1024':['encapsulate','decapsulate'],'ML-DSA-87':['sign','verify'],LMS:['sign','verify']
}
const message=Uint8Array.from({length:1024},(_,i)=>i&255)
const aad=Uint8Array.of(1,2,3)

async function prepare({provider:p,vectors},a,op,total){
  if(a==='ML-KEM-1024'){
    const enc=op==='encapsulate'
    const list=kemCases.filter(t=>enc?t.enc:t.dec)
    const calls=[]
    for(const t of list){
      if(enc){
        const sender=await p.kem.sender(bytes(t.ek))
        calls.push(()=>sender.encapsulate())
      }else{
        const receiver=await vectors.importExpanded(bytes(t.dk))
        const ct=bytes(t.c)
        calls.push(()=>receiver.decapsulate(ct))
      }
    }
    return {calls,ids:list.map(t=>t.id)}
  }
  let call
  if(p.hashes[a])call=()=>p.hashes[a].digest(message)
  else if(a==='AES-256-GCM'){
    const key=randomBytes(32)
    if(op==='encrypt'){
      const ivs=Array.from({length:total},(_,i)=>{const iv=Buffer.alloc(12);iv.writeUInt32BE(i,8);return iv})
      call=i=>p.aead.encrypt(key,ivs[i],message,aad)
    }else{
      const iv=randomBytes(12),box=await p.aead.encrypt(key,iv,message,aad)
      call=()=>p.aead.decrypt(key,iv,box,aad)
    }
  }else if(a==='ML-DSA-87'){
    if(op==='sign'){
      const signer=await p.signature.keygen()
      call=()=>signer.sign(message)
    }else{
      const v=cases.find(t=>t.source.startsWith('ML-DSA')&&t.testPassed)
      const [pk,m,s,ctx]=[v.pk,v.message,v.signature,v.context].map(bytes)
      call=()=>p.signature.verify(pk,m,s,ctx)
      return {calls:[call],ids:[v.id]}
    }
  }else if(op==='sign'){
    // Each disposable height-five tree supplies exactly 32 independent leaves.
    const signers=[]
    for(let i=0;i<total;i+=32)signers.push(await p.lms.disposableSigner())
    call=i=>signers[Math.floor(i/32)].sign(message)
  }else{
    const v=cases.find(t=>t.source.startsWith('LMS')&&t.testPassed)
    const [pk,m,s]=[v.pk,v.message,v.signature].map(bytes)
    call=()=>p.lms.verify(pk,m,s)
    return {calls:[call],ids:[v.id]}
  }
  return {calls:[call],ids:['message-1024-bytes']}
}

export async function performance(adapters,selected,rounds,preflight){
  const checked=preflight??await correctness(adapters,selected)
  const rows=[]
  for(const algorithm of selected)for(const operation of operations[algorithm]){
    const isKem=algorithm==='ML-KEM-1024'
    const warmup=isKem?200:algorithm==='LMS'?4:20
    const n=rounds*(isKem?95:1)
    const entries=[]
    for(const adapter of adapters){
      const provider=adapter.provider.id
      const row={provider,algorithm,operation}
      rows.push(row)
      if(algorithm==='LMS'&&!adapter.provider.lms){
        Object.assign(row,{status:'UNSUPPORTED',reason:'No LMS adapter'});continue
      }
      if(checked.some(r=>r.algorithm===algorithm&&r.provider===provider&&r.status==='FAIL')){
        Object.assign(row,{status:'SKIPPED',reason:'Correctness failed'});continue
      }
      try{
        const {calls,ids}=await prepare(adapter,algorithm,operation,n+warmup)
        entries.push({calls,row,us:[]})
        Object.assign(row,{warmup,ids})
      }catch{Object.assign(row,{status:'FAIL',reason:'Preparation failed'})}
    }
    // Rotate providers for each observation. Indexing and aggregation stay outside timing.
    for(let i=0;i<n+warmup;i++){
      for(let j=0;j<entries.length;j++){
        const {row,calls,us}=entries[(i+j)%entries.length]
        if(row.status==='FAIL')continue
        const call=calls[(i<warmup?i:i-warmup)%calls.length]
        try{
          const start=process.hrtime.bigint()
          const value=await call(i)
          const elapsed=process.hrtime.bigint()-start
          assert(value)
          if(i>=warmup)us.push(Number(elapsed)/1000)
        }catch{Object.assign(row,{status:'FAIL',reason:'Operation failed'})}
      }
    }
    for(const {row,us} of entries)if(!row.status)Object.assign(row,{status:'PASS',...stats(us)})
    const baseline=entries.find(x=>x.row.provider==='uuidna')?.row
    for(const {row} of entries)if(row.status==='PASS'&&baseline?.status==='PASS')
      row.uuidnaMeanOverProvider=baseline.mean/row.mean
  }
  return rows
}
