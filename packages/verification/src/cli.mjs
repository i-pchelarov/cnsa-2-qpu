import {parseArgs} from 'node:util'
import {algorithms} from '@cnsa-2-qpu/domain'
import {registry} from './registry.ts'
import {correctness,interoperability} from './checks.mjs'
import {performance} from './performance.mjs'
import {start,replay} from './reports.mjs'

const {values:opts}=parseArgs({args:process.argv.slice(3),options:{
  provider:{type:'string'},providers:{type:'string'},algorithm:{type:'string'},rounds:{type:'string',default:'20'},
  client:{type:'string'},server:{type:'string'},visible:{type:'boolean'},dir:{type:'string'},help:{type:'boolean',short:'h'}
}})
const task=process.argv[2]??'all'
if(opts.help||task==='--help'){
  console.log('node src/cli.mjs all|correctness|interoperability|handshake|performance|report [--providers uuidna,openssl,noble] [--algorithm ML-KEM-1024] [--rounds 20] [--client ID] [--server ID] [--visible] [--dir PATH]')
}else if(task==='report'){
  if(replay(opts.dir).FAIL)process.exitCode=1
}else{
  const providers=(opts.providers??opts.provider??Object.keys(registry).join(',')).split(',')
  const roles={client:opts.client,server:opts.server}
  for(const [role,id] of Object.entries(roles)){
    if(id!==undefined&&(task!=='handshake'||!providers.includes(id)||(role==='client'&&id==='openssl')))
      throw Error('Invalid handshake '+role)
  }
  const selected=opts.algorithm?[opts.algorithm]:[...algorithms]
  const rounds=Number(opts.rounds)
  if(!['all','correctness','interoperability','handshake','performance'].includes(task)||
     providers.some(id=>!Object.hasOwn(registry,id))||new Set(providers).size!==providers.length||
     (opts.provider&&opts.providers)||!selected.every(a=>algorithms.includes(a))||
     !Number.isInteger(rounds)||rounds<1||rounds>1000||opts.dir||
     (opts.algorithm&&task==='handshake'))throw Error('Invalid selection. See --help')
  const adapters=providers.map(id=>registry[id])
  const report=start({task,...roles,providers,algorithms:selected,rounds,visible:!!opts.visible},adapters)
  const stages={
    correctness:()=>correctness(adapters,selected),
    interoperability:()=>interoperability(adapters,selected),
    handshake:async()=>{
      if(opts.algorithm)return [{provider:'selection',algorithm:'session',operation:'exchange',status:'SKIPPED',reason:'Requires multiple algorithms'}]
      const {handshake}=await import('./handshake/run.mjs')
      return handshake(adapters,opts.visible,report.manifest.runtime,roles)
    },
    performance:()=>performance(adapters,selected,rounds,preflight)
  }
  let preflight
  for(const [stage,run] of Object.entries(stages)){
    if(task!=='all'&&stage!==task&&!(task==='performance'&&stage==='correctness'))continue
    console.error('Running '+stage)
    let rows
    try{rows=await run()}
    catch(error){
      const reason=stage==='handshake'?'Check Chrome, openssl CLI and loopback access':'Stage failed during setup'
      console.error(stage,reason,error.code??error.name)
      rows=[{provider:'runner',algorithm:'setup',operation:stage,status:'FAIL',reason}]
    }
    if(stage==='correctness')preflight=rows
    report.save(stage,rows)
  }
  const counts=report.finish()
  if(counts.FAIL||!counts.PASS)process.exitCode=1
}
