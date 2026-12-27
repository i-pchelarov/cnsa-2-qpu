# @cnsa-2-qpu/domain

Reusable asynchronous cryptographic contracts and algorithm names. The package has no runtime dependencies. The ESM entry and declarations are in dist. To rebuild use `npm run build:domain` in the verification package.

```ts
import { capabilities, type Provider, type Bytes } from '@cnsa-2-qpu/domain'

export async function exchange(sender: Provider, receiver: Provider): Promise<[Bytes, Bytes]> {
  const local = await receiver.kem.keygen()
  const remote = await sender.kem.sender(local.publicKey)
  const sent = await remote.encapsulate()
  return [sent.sharedSecret, await local.decapsulate(sent.ciphertext)]
}
```

This in-process example is for an equality assertion only. Never return both secrets across the wire. The receiver and signer expose public bytes and private operations, keeping provider-specific key types internal. Digest streams are single-use. Authenticated decryption returns null on authentication failure. The optional LMS interface exposes only disposable signers. Reserve persistent state separately before any operational signing.

Use capabilities(provider) to list supported operations. Adapter.vectors contains test-only hooks such as seeded key generation. Avoid passing these to application callers. See the [API](src/index.ts) and [implementation plan](../../ARCHITECTURE.md).
