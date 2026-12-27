import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {readFileSync,rmSync,appendFileSync} from 'node:fs'
import {join} from 'node:path'
import {check} from '../src/checks.mjs'

test('provider exceptions are not persisted verbatim',async()=>{
  const rows=[]
  await check(rows,'test','SHA-384','digest',()=>{throw Error('sensitive value')})
  assert.equal(rows[0].status,'FAIL')
  assert(!JSON.stringify(rows).includes('sensitive value'))
})
test('selected results replay and modified reports are refused',()=>{
  const cli=(...args)=>execFileSync(process.execPath,['src/cli.mjs',...args],{encoding:'utf8',stdio:'pipe'})
  const result=cli('correctness','--provider','uuidna','--algorithm','SHA-384')
  const dir=result.match(/Reports in (.*)/)[1]
  assert(dir.startsWith(join(process.cwd(),'reports')+'/'))
  try{
    const manifest=JSON.parse(readFileSync(join(dir,'manifest.json')))
    assert.equal(manifest.counts.PASS,3)
    assert.equal(result,cli('report','--dir',dir))
    appendFileSync(join(dir,'correctness.json'),' ')
    assert.throws(()=>cli('report','--dir',dir),/checksum mismatch/)
  }finally{rmSync(dir,{recursive:true,force:true})}
})
