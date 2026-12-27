import {sha384,sha512} from '@noble/hashes/sha2.js'
import {gcm} from '@noble/ciphers/aes.js'
import {ml_kem1024 as k} from '@noble/post-quantum/ml-kem.js'
import {ml_dsa87} from '@noble/post-quantum/ml-dsa.js'
import type {Adapter} from '@cnsa-2-qpu/domain'
import {portable,digest,sizes} from './portable.ts'

const {kem,signature,vectors}=portable(k,ml_dsa87,{
  async checkPublic(pk){
    try{k.prepare(pk);return true}catch{return false}
  },
  async checkPrivate(sk){
    try{k.decapsulate(new Uint8Array(1568),sk);return true}catch{return false}
  }
})
export const noble: Adapter={vectors,provider:{
  id:'noble',kem,signature,
  hashes:{'SHA-384':digest(sha384,sha384.create),'SHA-512':digest(sha512,sha512.create)},
  aead:{
    async encrypt(key,iv,m,aad){
      sizes(key,iv)
      const out=gcm(key,iv,aad).encrypt(m)
      return {ciphertext:out.slice(0,-16),tag:out.slice(-16)}
    },
    async decrypt(key,iv,{ciphertext,tag},aad){
      sizes(key,iv)
      if(tag.length!==16)return null
      const input=new Uint8Array(ciphertext.length+16)
      input.set(ciphertext);input.set(tag,ciphertext.length)
      try{return gcm(key,iv,aad).decrypt(input)}catch{return null}
    }
  }
}}
