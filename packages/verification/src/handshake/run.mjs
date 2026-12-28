import {chromium} from 'playwright-core'
import {build} from 'esbuild'
import {fileURLToPath} from 'node:url'
import {listen} from './server.mjs'
import {check} from '../checks.mjs'
import assert from 'node:assert/strict'

export async function handshake(adapters,visible=false,runtime={},{client,server}={}){
  const clients=adapters.filter(a=>a.provider.id!=='openssl'&&(!client||a.provider.id===client))
  const servers=adapters.filter(a=>!server||a.provider.id===server)
  if(!clients.length)return [{provider:'openssl',algorithm:'session',operation:'browser',status:'UNSUPPORTED',reason:'Node backend cannot run in Chrome'}]
  const js=await build({entryPoints:[fileURLToPath(new URL('browser.mjs',import.meta.url))],
    bundle:true,platform:'browser',format:'iife',write:false})
  const host=await listen(js.outputFiles[0].contents)
  const rows=[]
  let browser
  try{
    browser=await chromium.launch({executablePath:process.env.CHROME??'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      headless:!visible,args:['--disable-background-networking','--ignore-certificate-errors-spki-list='+host.pin]})
    runtime.chrome=browser.version()
    const page=await browser.newPage()
    await page.goto(host.origin)
    for(const {provider:c} of clients)for(const {provider:s} of servers){
      for(const [mode,expected] of Object.entries({
        valid:'authenticated echo','wrong-server':'server rejected','wrong-client':'client rejected',
        confirmation:'client rejected',replay:'replay rejected',tamper:'record rejected'
      })){
        await check(rows,c.id+' browser → '+s.id+' server','session',mode,async()=>{
          const pin=await host.reset(s)
          const clientPin=await page.evaluate(([id,pk])=>window.provision(id,pk),[c.id,mode==='wrong-server'?'00':pin])
          host.trust(mode==='wrong-client'?pin:clientPin)
          const result=await page.evaluate(m=>window.exchange(m),mode)
          assert.equal(result,expected)
        })
      }
    }
    return rows
  }finally{host.close();await browser?.close()}
}
