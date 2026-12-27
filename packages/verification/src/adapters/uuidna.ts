import * as u from '@cnsa-2-qpu/ml-kem/cnsa'
import type {Adapter} from '@cnsa-2-qpu/domain'
import {portable,digest} from './portable.ts'

const k=u.ML_KEM_1024
const {kem,signature,vectors}=portable(k,u.ML_DSA_87,{
  async checkPublic(pk){return k.checkPublicKey(pk)},
  async checkPrivate(sk){return k.checkSecretKey(sk)}
})
export const uuidna: Adapter={vectors,provider:{
  id:'uuidna',kem,signature,
  hashes:{'SHA-384':digest(u.sha384,u.sha384Stream),'SHA-512':digest(u.sha512,u.sha512Stream)},
  aead:{
    async encrypt(...args){return u.aes256gcmEncrypt(...args)},
    async decrypt(key,iv,box,aad){return u.aes256gcmDecrypt(key,iv,box.ciphertext,box.tag,aad)}
  },
  lms:{
    async disposableSigner(){
      const key={lmsType:10,otsType:5,I:crypto.getRandomValues(new Uint8Array(16)),seed:crypto.getRandomValues(new Uint8Array(24))}
      let q=0
      return {publicKey:u.lmsPublicKey(key),remaining:()=>32-q,async sign(message){
        if(q>=32)throw Error('Disposable LMS tree exhausted')
        const index=q++
        return u.lmsSign(key,index,message).signature
      }}
    },
    async verify(pk,m,s){return u.lmsVerify(pk,m,s)}
  }
}}
