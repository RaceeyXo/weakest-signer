#!/usr/bin/env bash
# Downloads the admin contracts' code from mainnet by hash, then runs it locally
# against the rules in scanner/src/layerzero.ts. Sends no transaction.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
(cd "$here/../../scanner" && npx tsx scripts/fetch-wasm.ts "$here/wasm" \
  82aebc69ff8398deaf4ce031bb7624af949ade992c4cbe890655735cda0d2cda \
  1e5c228ae575c63b17e6988094079d3d595a9abfa76668039c99a989a0e2384a \
  fb3b52caecc69149fa8e7b5b7f031bbdf1feae5df01987eb1643cc58e896d323 \
  7978a6dbc1e776ec8e3e6c0feae9925435528a887a9795024d0aa176060ccd93 \
  1ee6d3eafaf2b10699e884685960b23ef0e3f0095d6588a9e54a933ecb2e9781 \
  c1e1fce3259166b6bc17ff0085319bb7a312cb4d4ab1dded98e60ae32a43a7ca \
  b4c2c0592b7874202fdb88d2b5baa3972b4ee5be298eea3e37582d09af77c72e \
  7f59b1e8865ffd1bfb3437707ac5b12d87a3a828827e200e3ac9418809195945)
cd "$here" && cargo test --locked
