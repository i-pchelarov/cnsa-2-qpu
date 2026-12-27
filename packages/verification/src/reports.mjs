import {readFileSync,writeFileSync,mkdirSync,readdirSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {cpus} from 'node:os'
import {fileURLToPath} from 'node:url'
import {join,resolve} from 'node:path'
import {createHash} from 'node:crypto'
import {pins} from './fixtures.mjs'
import {capabilities} from '@cnsa-2-qpu/domain'

const root=fileURLToPath(new URL('../',import.meta.url))
const git=(...args)=>{
  try{return execFileSync('git',args,{cwd:root,encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim()}
  catch{return null}
}
const version=name=>JSON.parse(readFileSync(join(root,'node_modules',name,'package.json'))).version
const aggregate=rows=>Object.fromEntries(['PASS','FAIL','UNSUPPORTED','SKIPPED'].map(s=>[s,rows.filter(r=>r.status===s).length]))
const sha=data=>createHash('sha256').update(data).digest('hex')
const folder=join(root,'reports')
const format=x=>x?.toFixed(2)??'—'
export function start(config,adapters){
  const date=new Date().toISOString()
  const directory=join(folder,date.replaceAll(':','-'))
  mkdirSync(directory,{recursive:true})
  const manifest={date,revision:git('rev-parse','HEAD'),dirty:!!git('status','--porcelain'),
    runtime:{node:process.version,openssl:process.versions.openssl,os:process.platform,arch:process.arch,cpu:cpus()[0]?.model},
    versions:Object.fromEntries(['@cnsa-2-qpu/domain','@cnsa-2-qpu/ml-kem','@noble/post-quantum','@noble/hashes','@noble/ciphers','playwright-core','esbuild'].map(name=>[name,version(name)])),
    config,fixtures:pins,capabilities:Object.fromEntries(adapters.map(a=>[a.provider.id,capabilities(a.provider)])),files:{}}
  const phases={}
  function save(name,rows){
    phases[name]=rows
    const text=JSON.stringify(rows,null,2)+'\n'
    writeFileSync(join(directory,name+'.json'),text)
    manifest.files[name]={sha256:sha(text),...aggregate(rows)}
  }
  function finish(){
    manifest.counts=aggregate(Object.values(phases).flat())
    manifest.finished=new Date().toISOString()
    writeFileSync(join(directory,'manifest.json'),JSON.stringify(manifest,null,2)+'\n')
    render(directory,manifest,phases)
    return manifest.counts
  }
  return {directory,manifest,save,finish}
}
function render(directory,manifest,phases){
  const lines=['# Verification run','',manifest.date+' · '+manifest.runtime.cpu+' · Node '+manifest.runtime.node,
    '', 'Provider selection · '+manifest.config.providers.join(', '),'',
    '| Stage | Pass | Fail | Unsupported | Skipped |','|---|---:|---:|---:|---:|']
  for(const [name,r] of Object.entries(manifest.files))lines.push('| '+name+' | '+[r.PASS,r.FAIL,r.UNSUPPORTED,r.SKIPPED].join(' | ')+' |')
  lines.push('','Counts refer to observations. An unsupported capability is outside pass totals.')
  const issues=Object.entries(phases).flatMap(([name,rows])=>rows.filter(r=>r.status!=='PASS').map(r=>[name,r.provider,r.algorithm,r.operation,r.status,r.reason].join(' · ')))
  if(issues.length)lines.push('','## Coverage and exceptions','',...[...new Set(issues)].map(x=>'- '+x))
  if(phases.correctness?.some(r=>r.algorithm==='ML-KEM-1024'))lines.push('','See correctness.json for per-fixture coverage. Node checks seeded public keys, saved decapsulation and randomized agreement. Its public API cannot supply encapsulation coins.')
  if(phases.performance){
    const rows=phases.performance.filter(r=>r.status==='PASS')
    lines.push('','## Latency in microseconds','',
      'Complete awaited API calls. Ratio = UUIDNA mean / provider mean. Above 1 means the listed provider was faster. SD uses the population formula.','',
      '| Algorithm | Operation | Provider | n | Mean | Median | Min | Max | SD | p95 | p99 | Ratio |','|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
    for(const r of rows)lines.push('| '+[r.algorithm,r.operation,r.provider,r.n,...['mean','median','min','max','sd','p95','p99','uuidnaMeanOverProvider'].map(k=>format(r[k]))].join(' | ')+' |')
    lines.push('','## Histograms','', 'Each interval includes its lower bound. Omitted bins are empty across all providers.')
    for(const key of new Set(rows.map(r=>r.algorithm+' '+r.operation))){
      const group=rows.filter(r=>r.algorithm+' '+r.operation===key)
      const bounds=new Set(group.flatMap(r=>Object.keys(r.bins).map(Number)))
      lines.push('','### '+key,'','| µs | '+group.map(r=>r.provider).join(' | ')+' |','|---|'+'---:|'.repeat(group.length))
      for(const hi of [...bounds].sort((a,b)=>a-b))lines.push('| '+(hi===1?0:hi/2)+'–'+hi+' | '+group.map(r=>r.bins[hi]??0).join(' | ')+' |')
    }
  }
  const text=lines.join('\n')+'\n'
  writeFileSync(join(directory,'summary.md'),text)
  writeFileSync(join(directory,'execution.log'),text)
  console.log(text+'\nReports in '+directory)
}
export function replay(path){
  const directory=path?resolve(path):join(folder,readdirSync(folder).sort().at(-1))
  const manifest=JSON.parse(readFileSync(join(directory,'manifest.json')))
  const phases={}
  for(const [name,info] of Object.entries(manifest.files)){
    if(!['correctness','interoperability','handshake','performance'].includes(name))throw Error('Unknown phase')
    const data=readFileSync(join(directory,name+'.json'))
    if(sha(data)!==info.sha256)throw Error('Phase checksum mismatch')
    phases[name]=JSON.parse(data)
  }
  render(directory,manifest,phases)
  return manifest.counts
}
