import {uuidna} from '../adapters/uuidna.ts'
import {noble} from '../adapters/noble.ts'
import {hex,bytes,nonce,transcript,derive,seal,open} from './common.mjs'
let client,identity,server
// Only public identity keys cross the controller boundary.
window.provision=async (id,serverPin)=>{
  client=({uuidna,noble})[id].provider
  identity=await client.signature.keygen()
  server=serverPin
  return hex(identity.publicKey)
}
async function post(path,payload){
  const res=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
  if(!res.ok)return {error:res.status}
  return res.json()
}
window.exchange=async mode=>{
  const {hello,signature}=await post('/hello',{})
  if(hello.server!==server||!await client.signature.verify(bytes(server),transcript('server',hello),bytes(signature)))
    return 'server rejected'
  if(mode!=='wrong-client'&&hello.client!==hex(identity.publicKey))throw Error('Incorrect client pin')
  const sender=await client.kem.sender(bytes(hello.kem))
  const {ciphertext,sharedSecret}=await sender.encapsulate()
  const ct=hex(ciphertext),full=transcript('client',hello,ct)
  const keys=await derive(sharedSecret,full)
  sharedSecret.fill(0)
  const answer={id:hello.id,ct,signature:hex(await identity.sign(full)),proof:await keys.client.sign()}
  if(mode==='confirmation')answer.proof='00'.repeat(48)
  const result=await post('/authenticate',answer)
  if(result.error===403)return 'client rejected'
  if(!await keys.server.verify(result.proof))throw Error('Server confirmation failed')
  if(mode==='replay')return (await post('/authenticate',answer)).error===409?'replay rejected':'unexpected'
  const message=bytes(nonce())
  const box=await seal(client,keys.request,keys.aad,message)
  if(mode==='tamper')box.tag='00'.repeat(16)
  const response=await post('/record',{id:hello.id,box})
  if(response.error===403)return 'record rejected'
  const plain=await open(client,keys.reply,keys.aad,response)
  if(!plain||hex(plain)!==hex(message))throw Error('Record mismatch')
  return 'authenticated echo'
}
