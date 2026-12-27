import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {ML_KEM} from '@cnsa-2-qpu/ml-kem'
assert(process.permission && !process.permission.has('net'))
process.permission.drop('fs.read')
assert.throws(()=>readFileSync(import.meta.filename),{code:'ERR_ACCESS_DENIED'})
assert(!process.permission.has('fs.write',import.meta.filename))
for(const kem of Object.values(ML_KEM)){
  const pair=kem.keygen()
  const sent=kem.encapsulate(pair.publicKey)
  assert.deepEqual(kem.decapsulate(sent.cipherText,pair.secretKey),sent.sharedSecret)
}
console.log('PASS all three sets without filesystem or network permissions after import')
