import * as c from 'node:crypto'
import type {Adapter, Bytes, Receiver} from '@cnsa-2-qpu/domain'
import {digest,sizes} from './portable.ts'

function pub(pk:Bytes,asymmetricKeyType:'ml-kem-1024'|'ml-dsa-87'){
  return c.createPublicKey({key:Buffer.from(pk),format:'raw-public',asymmetricKeyType})
}
// Node accepts a private KeyObject directly. @types/node 26.0 omits that overload.
declare module "node:crypto" { function createPublicKey(key: c.KeyObject): c.KeyObject }
function raw(sk:c.KeyObject){return c.createPublicKey(sk).export({format:'raw-public'})}
// RFC 9935 expanded-only ML-KEM-1024 PKCS#8 key.
function expanded(sk:Bytes){
  if(sk.length!==3168)throw RangeError('Invalid secret key length')
  const prefix=Buffer.from('30820c78020100300b060960864801650304040304820c6404820c60','hex')
  return c.createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([prefix,sk])})
}
function receiver(sk:c.KeyObject):Receiver{
  return {publicKey:raw(sk),async decapsulate(ct){return c.decapsulate(sk,ct)}}
}
const sha=(name:string)=>digest(m=>c.createHash(name).update(m).digest(),()=>c.createHash(name))
export const openssl: Adapter={
  vectors:{
    async seededKeygen(seed){
      return {publicKey:raw(c.createPrivateKey({format:'raw-seed',key:Buffer.from(seed),asymmetricKeyType:'ml-kem-1024'}))}
    },
    async importExpanded(sk){return receiver(expanded(sk))},
    async checkPrivate(sk){try{expanded(sk);return true}catch{return false}},
    async checkPublic(pk){try{pub(pk,'ml-kem-1024');return true}catch{return false}}
  },
  provider:{
    id:'openssl',hashes:{'SHA-384':sha('sha384'),'SHA-512':sha('sha512')},
    aead:{
      async encrypt(k,iv,m,aad){
        sizes(k,iv)
        const cipher=c.createCipheriv('aes-256-gcm',k,iv)
        cipher.setAAD(aad)
        return {ciphertext:Buffer.concat([cipher.update(m),cipher.final()]),tag:cipher.getAuthTag()}
      },
      async decrypt(k,iv,{ciphertext,tag},aad){
        sizes(k,iv)
        if(tag.length!==16)return null
        const dec=c.createDecipheriv('aes-256-gcm',k,iv)
        dec.setAAD(aad);dec.setAuthTag(tag)
        try{return Buffer.concat([dec.update(ciphertext),dec.final()])}catch{return null}
      }
    },
    kem:{
      async keygen(){return receiver(c.generateKeyPairSync('ml-kem-1024').privateKey)},
      async sender(pk){
        const key=pub(pk,'ml-kem-1024')
        return {async encapsulate(){
          const {sharedKey,ciphertext}=c.encapsulate(key)
          return {sharedSecret:sharedKey,ciphertext}
        }}
      }
    },
    signature:{
      async keygen(){
        const key=c.generateKeyPairSync('ml-dsa-87').privateKey
        return {publicKey:raw(key),async sign(m,context){return c.sign(null,m,{key,context})}}
      },
      async verify(pk,m,s,context){return c.verify(null,m,{key:pub(pk,'ml-dsa-87'),context},s)}
    }
  }
}
