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
const scheme: KemScheme = ML_KEM_1024
const pair: KeyPair = scheme.keygen()
if (!scheme.checkPublicKey(pair.publicKey) || ML_KEM_768 !== ML_KEM['ML-KEM-768']) throw Error('Package mismatch')
TS
tsc --strict --module NodeNext --target ES2022 check.mts
node check.mjs
echo 'PASS packed ESM and declarations'
node node_modules/@cnsa-2-qpu/ml-kem/benchmark/run.mjs --rounds 1 --output latency.log
grep -q 'DECAPSULATE · 95 calls' latency.log
echo 'PASS standalone benchmark from offline package'
