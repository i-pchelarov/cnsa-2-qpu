import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {formatReport,summary} from '../benchmark/report.mjs'

const run=fileURLToPath(new URL('../benchmark/run.mjs',import.meta.url))
const dir=mkdtempSync(join(tmpdir(),'kem-latency-'))
try{
  const log=join(dir,'test.json')
  const invoke=(...args)=>execFileSync(process.execPath,[run,...args],{cwd:dir,encoding:'utf8',stdio:'pipe'})
  assert.throws(()=>invoke('--rounds','0'),/Rounds must/)
  assert.equal(invoke('--rounds','1','--json','--output',log),'')
  const report=JSON.parse(readFileSync(log))
  assert.equal(new Set(report.rows.map(t=>t.id)).size,100)
  assert.equal(report.rows.filter(t=>t.id.startsWith('local-')).length,20)
  for(const name of ['encapsulate','decapsulate']){
    for(const impl of ['node','uuidna']){
      const s=report.results[name][impl]
      const v=s.values.toSorted((a,b)=>a-b)
      assert.equal(v.length,95)
      assert.equal(s.n,95)
      assert.equal(s.mean,v.reduce((a,b)=>a+b)/95)
      assert.equal(s.p95,v[90])
      assert.equal(s.p99,v[94])
      assert.equal(Object.values(s.bins).reduce((a,b)=>a+b),95)
    }
  }
  assert.deepEqual(summary([0,0.5,1,1.5,2,4]).bins,{1:2,2:2,4:1,8:1})
  const text=formatReport(report)
  for(const label of ['ENCAPSULATE','DECAPSULATE','p95','p99','Node count','UUIDNA count'])assert(text.includes(label))
  assert(!JSON.stringify(report).match(/sharedSecret|secretKey|KiB/))
  console.log('PASS fixture coverage, JSON file, histogram bins, nearest ranks and report format')
}finally{
  rmSync(dir,{recursive:true,force:true})
}
