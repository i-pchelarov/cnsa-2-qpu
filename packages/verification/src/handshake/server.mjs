import {createServer} from 'node:https'
import {once} from 'node:events'
import {execFileSync} from 'node:child_process'
import {createHash,X509Certificate} from 'node:crypto'
import {mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {nonce,hex,bytes,transcript,derive,seal,open} from './common.mjs'

function certificate(){
  const dir=mkdtempSync(join(tmpdir(),'cnsa-tls-'))
  try{
    execFileSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
      '-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
      '-keyout','tls.key','-out','tls.crt'],{cwd:dir,stdio:'pipe'})
    const key=readFileSync(join(dir,'tls.key')),cert=readFileSync(join(dir,'tls.crt'))
    const spki=new X509Certificate(cert).publicKey.export({format:'der',type:'spki'})
    return {key,cert,pin:createHash('sha256').update(spki).digest('base64')}
  }finally{rmSync(dir,{recursive:true,force:true})}
}

export async function listen(bundle){
  const {key,cert,pin}=certificate()
  let origin,peer,p,identity,pending,confirmed
  const server=createServer({key,cert,minVersion:'TLSv1.3'},async(req,res)=>{
    const send=(code,body={})=>{
      res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'})
      res.end(JSON.stringify(body))
    }
    try{
      if('https://'+req.headers.host!==origin||req.socket.getProtocol()!=='TLSv1.3')return send(403)
      if(req.method==='GET'&&req.url==='/'){
        res.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'"})
        return res.end('<title>Local identity test</title><p>Local ML-KEM and ML-DSA verification</p><script src="/client.js"></script>')
      }
      if(req.method==='GET'&&req.url==='/client.js'){
        res.writeHead(200,{'Content-Type':'text/javascript'})
        return res.end(bundle)
      }
      if(req.method!=='POST'||req.headers.origin!==origin||req.headers['content-type']!=='application/json'||!peer)return send(403)
      let body=''
      for await(const part of req){body+=part;if(body.length>32768)return send(413)}
      const data=JSON.parse(body)
      if(req.url==='/hello'){
        const receiver=await p.kem.keygen()
        const hello={id:nonce(),server:hex(identity.publicKey),client:peer,kem:hex(receiver.publicKey)}
        pending={receiver,hello}
        confirmed=null
        const signature=hex(await identity.sign(transcript('server',hello)))
        return send(200,{hello,signature})
      }
      if(req.url==='/authenticate'){
        if(!pending||pending.hello.id!==data.id)return send(409)
        const {receiver,hello}=pending
        pending=null
        const full=transcript('client',hello,data.ct)
        if(!await p.signature.verify(bytes(peer),full,bytes(data.signature)))return send(403)
        const secret=await receiver.decapsulate(bytes(data.ct))
        const keys=await derive(secret,full)
        secret.fill(0)
        if(!await keys.client.verify(data.proof))return send(403)
        confirmed={id:data.id,keys}
        return send(200,{proof:await keys.server.sign()})
      }
      if(req.url==='/record'){
        if(!confirmed||confirmed.id!==data.id)return send(409)
        const {keys}=confirmed
        confirmed=null
        const msg=await open(p,keys.request,keys.aad,data.box)
        if(!msg)return send(403)
        return send(200,await seal(p,keys.reply,keys.aad,msg))
      }
      send(404)
    }catch{send(400)}
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  origin='https://127.0.0.1:'+server.address().port
  return {origin,pin,
    async reset(provider){
      peer=pending=confirmed=null
      p=provider
      identity=await p.signature.keygen()
      return hex(identity.publicKey)
    },
    trust(client){peer=client},
    close(){server.closeAllConnections();server.close()}
  }
}
