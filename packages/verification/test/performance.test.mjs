import assert from 'node:assert/strict'
import test from 'node:test'
import {stats,performance} from '../src/performance.mjs'
import {registry} from '../src/registry.ts'
import {algorithms} from '@cnsa-2-qpu/domain'
test('nearest rank, histogram, median and population deviation',()=>{
  const s=stats([2,1,0,3])
  assert.deepEqual(s.bins,{1:1,2:1,4:2})
  assert.equal(s.sd,Math.sqrt(1.25))
  assert.equal(s.median,1.5)
  assert.equal(s.p95,3)
  assert.equal(stats(Array.from({length:100},(_,i)=>i+1)).p99,99)
})
test('latency series use eligible samples through the common API',async()=>{
  const rows=await performance(Object.values(registry),algorithms,2)
  assert.equal(rows.length,30)
  assert.deepEqual(rows.filter(r=>r.status==='FAIL').map(r=>[r.provider,r.algorithm,r.operation]),[])
  assert.equal(rows.filter(r=>r.status==='UNSUPPORTED').length,4)
  for(const r of rows.filter(r=>r.status==='PASS')){
    assert.equal(r.n,r.algorithm==='ML-KEM-1024'?190:2)
    assert.equal(Object.values(r.bins).reduce((a,b)=>a+b),r.n)
    assert(r.uuidnaMeanOverProvider>0)
  }
})
