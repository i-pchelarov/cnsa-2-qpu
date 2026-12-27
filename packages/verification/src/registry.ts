import {uuidna} from './adapters/uuidna.ts'
import {noble} from './adapters/noble.ts'
import {openssl} from './adapters/openssl.ts'
import type {Adapter,Id} from '@cnsa-2-qpu/domain'
export const registry: Record<Id,Adapter>={uuidna,openssl,noble}
