import assert from 'node:assert/strict'
import {TABLES} from '../../../src/quantum/uuid/programs/1/2/a/4/3/2/a/8/index.ts'
import {TABLES as local} from '../dist/tables.js'
assert.deepEqual(local.SPONGES,TABLES.SPONGES)
console.log('PASS upstream sponge table')
