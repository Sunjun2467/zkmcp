#!/usr/bin/env bash
# Rebuild the predicate circuit and run a local, single-contributor Groth16 setup.
#
# Prebuilt artifacts (predicate.wasm, predicate_final.zkey, vk.json) are already
# committed in circuits/build/, so this is only needed to rebuild them. Running it
# generates NEW keys; proofs made with the old keys will no longer verify.
#
# Requires: circom 2.x on PATH, and `npm install` run at the repository root.
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
SNARKJS="$ROOT/node_modules/.bin/snarkjs"
rand() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

mkdir -p build
circom predicate.circom --r1cs --wasm --sym -l "$ROOT/node_modules" -o build
cd build

# Phase 1 (Powers of Tau), single local contributor
"$SNARKJS" powersoftau new bn128 12 pot12_0000.ptau
"$SNARKJS" powersoftau contribute pot12_0000.ptau pot12_0001.ptau --name="local" -e="$(rand)"
"$SNARKJS" powersoftau prepare phase2 pot12_0001.ptau pot12_final.ptau

# Phase 2 (circuit-specific), single local contributor
"$SNARKJS" groth16 setup predicate.r1cs pot12_final.ptau predicate_0000.zkey
"$SNARKJS" zkey contribute predicate_0000.zkey predicate_final.zkey --name="local" -e="$(rand)"
"$SNARKJS" zkey export verificationkey predicate_final.zkey vk.json

echo "Done: build/predicate_js/, build/predicate_final.zkey, build/vk.json"
