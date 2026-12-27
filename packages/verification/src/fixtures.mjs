import {readFileSync} from 'node:fs'
import {hash} from 'node:crypto'
import assert from 'node:assert/strict'
import pins from '../fixtures/manifest.json' with {type:'json'}
export {pins}
export const bytes=s=>Uint8Array.fromHex(s)
const data={}
for(const [path,digest] of Object.entries(pins)){
  const content=readFileSync(new URL('../../ml-kem/'+path,import.meta.url))
  assert.equal(hash('sha256',content),digest,'Fixture integrity failure: '+path)
  data[path]=JSON.parse(content)
}
const {extra,supplement}=data['benchmark/extra.json']
const nist=[]
for(const name of ['keyGen','encapDecap']){
  const file=data['test/vectors/ML-KEM-'+name+'-FIPS203.json']
  for(const g of file.testGroups.filter(g=>g.parameterSet==='ML-KEM-1024')){
    const kind=g.function??name
    for(const t of g.tests)nist.push({...t,kind,id:kind+'-'+t.tcId})
  }
}
assert.equal(nist.length,80)
assert.equal(extra.length,20)
export const kemCases=[...nist,...extra].map(t=>({
  ...t,...supplement[t.id],
  enc:!(t.kind==='encapsulationKeyCheck'&&!t.testPassed),
  dec:!(t.kind==='decapsulationKeyCheck'&&!t.testPassed)
}))
assert.equal(new Set(kemCases.map(t=>t.id)).size,100)
for(const field of ['enc','dec'])assert.equal(kemCases.filter(t=>t[field]).length,95)
export const cases=data['test/vectors/cnsa.json'].cases
assert.equal(cases.length,14)
