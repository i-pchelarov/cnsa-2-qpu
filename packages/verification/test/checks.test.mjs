import test from 'node:test'
import assert from 'node:assert/strict'
import {algorithms} from '@cnsa-2-qpu/domain'
import {registry} from '../src/registry.ts'
import {correctness,interoperability} from '../src/checks.mjs'
for(const adapter of Object.values(registry))test('fixtures '+adapter.provider.id,async()=>{
  const results=await correctness([adapter],algorithms)
  assert.deepEqual(results.filter(r=>r.status==='FAIL'),[])
  assert.equal(results.filter(r=>r.algorithm==='ML-KEM-1024'&&r.fixture&&r.status==='PASS').length,100)
  assert.equal(results.filter(r=>r.status==='UNSUPPORTED').length,({uuidna:0,openssl:6,noble:5})[adapter.provider.id])
})
test('all provider pairs',async()=>{
  const results=await interoperability(Object.values(registry),algorithms)
  assert.equal(results.length,54)
  assert.deepEqual(results.filter(r=>r.status==='FAIL'),[])
  assert.equal(results.filter(r=>r.status==='PASS').length,46)
})
