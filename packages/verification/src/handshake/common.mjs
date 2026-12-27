// Fixed-position arrays of strings and lowercase hex keep the test transcript unambiguous.
export const hex=b=>new Uint8Array(b).toHex()
export const bytes=s=>Uint8Array.fromHex(s)
export const encode=s=>new TextEncoder().encode(s)
export const nonce=()=>hex(crypto.getRandomValues(new Uint8Array(32)))
const subtle=crypto.subtle
export const transcript=(role,hello,ct='')=>encode(JSON.stringify([
  'local-verification-v1',role,hello.id,hello.client,hello.server,hello.kem,ct
]))
export async function derive(secret,full){
  const hash='SHA-384'
  const aad=new Uint8Array(await subtle.digest(hash,full))
  const base=await subtle.importKey('raw',secret,'HKDF',false,['deriveBits'])
  const expand=async (purpose,size)=>new Uint8Array(await subtle.deriveBits({
    name:'HKDF',hash,salt:aad,info:encode('local-verification-v1/'+purpose)
  },base,size))
  async function proof(role){
    const key=await subtle.importKey('raw',await expand(role+'-confirm',384),{name:'HMAC',hash},false,['sign','verify'])
    return {sign:async()=>hex(await subtle.sign('HMAC',key,aad)),
      verify:s=>subtle.verify('HMAC',key,bytes(s),aad)}
  }
  return {aad,client:await proof('client'),server:await proof('server'),
    request:await expand('request',256),reply:await expand('reply',256)}
}
// Each direction has its own single-use key and carries exactly one record.
export async function seal(p,key,aad,m){
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const box=await p.aead.encrypt(key,iv,m,aad)
  return {iv:hex(iv),ciphertext:hex(box.ciphertext),tag:hex(box.tag)}
}
export async function open(p,key,aad,b){
  return p.aead.decrypt(key,bytes(b.iv),{ciphertext:bytes(b.ciphertext),tag:bytes(b.tag)},aad)
}
