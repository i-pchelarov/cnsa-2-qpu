#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
export npm_config_cache="$work/cache"
trap 'rm -rf "$work"' EXIT
file=$(npm pack --silent --ignore-scripts --pack-destination "$work")
cd "$work"
echo '{"private":true,"type":"module"}' > package.json
npm install --offline --ignore-scripts --no-audit --no-fund "./$file"
cat > check.mts <<'TS'
import {ML_KEM_1024, type KemScheme, type KeyPair} from '@cnsa-2-qpu/ml-kem'
import {ML_KEM} from '@cnsa-2-qpu/ml-kem/fips203'
import {ML_KEM_768} from '@cnsa-2-qpu/ml-kem/ml-kem'
import * as node from '@cnsa-2-qpu/ml-kem/node'
import * as core from '@cnsa-2-qpu/ml-kem/cnsa'
import { ML_DSA_87, type DsaScheme } from '@cnsa-2-qpu/ml-kem/fips204'
import { ML_DSA_87 as dsa } from '@cnsa-2-qpu/ml-kem/ml-dsa'
import { sha384, sha512 } from '@cnsa-2-qpu/ml-kem/sha2'
import { aes256gcmEncrypt } from '@cnsa-2-qpu/ml-kem/aes-256-gcm'
import { lmsVerify, type LmsKey } from '@cnsa-2-qpu/ml-kem/hss-lms'
const signer: DsaScheme = ML_DSA_87
if (node.ML_DSA_87 !== signer || dsa !== signer || core.lmsVerify !== lmsVerify ||
    core.sha384 !== sha384 || core.sha512 !== sha512 || core.aes256gcmEncrypt !== aes256gcmEncrypt)
  throw Error('CNSA subpath mismatch')
const scheme: KemScheme = ML_KEM_1024
const pair: KeyPair = scheme.keygen()
if (!scheme.checkPublicKey(pair.publicKey) || ML_KEM_768 !== ML_KEM['ML-KEM-768']) throw Error('Package mismatch')
TS
tsc --strict --module NodeNext --target ES2022 check.mts
node check.mjs
node -e "const api=require('@cnsa-2-qpu/ml-kem/node'); require('node:assert/strict').equal(api.sha512(new Uint8Array()).length,64)"
echo 'PASS packed ESM and declarations'
node node_modules/@cnsa-2-qpu/ml-kem/benchmark/run.mjs --rounds 1 --output latency.log
grep -q 'DECAPSULATE · 95 calls' latency.log
echo 'PASS standalone benchmark from offline package'
