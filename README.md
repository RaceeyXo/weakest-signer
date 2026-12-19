# Weakest Signer

**A wallet can be quantum-safe while the token inside it is not.**

Stellar Protocol 30 made post-quantum (ML-DSA) signatures verifiable in Soroban, and a wave of quantum-safe wallets followed. But a token's safety does not depend on the holder's wallet. It depends on whoever can **mint, freeze, claw back or take over** the asset, and today that is almost always a classic Ed25519 key, which a large quantum computer could forge.

Weakest Signer traces every key that controls a Stellar asset, tells you which capabilities an attacker could exercise by forging only quantum-vulnerable signatures, and publishes the verdict **on chain, signed with ML-DSA-65 and verified by Soroban's own post-quantum host function**, so a lending pool or wallet can check an asset before accepting it.

Built for [Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit) (14–29 December 2026).

## Who it is for

- **Lending and DeFi protocols** deciding which assets to accept as collateral: one `check()` call returns SAFE, EXPOSED or UNKNOWN.
- **Token and RWA issuers** preparing for Stellar's Quantum Preparedness Plan (classic-account post-quantum signers, Q1 2027): see exactly which key to migrate first.
- **Auditors and wallets** who want a reproducible, signed record of an asset's authority graph.

## How it works

```
 asset CODE:ISSUER
        │
        ▼
 ┌──────────────┐   Horizon: issuer signers, weights, thresholds, flags
 │   scanner    │   RPC: Stellar Asset Contract admin (instance storage)
 │ (TypeScript) │
 └──────┬───────┘
        │ for each capability: can Ed25519 signers alone reach the threshold?
        ▼
   report (canonical JSON) ── sha256 ──► report hash
        │
        │ ML-DSA-65 signature over: WSv1 ‖ subject ‖ report hash ‖ verdict ‖ ledger ‖ network id
        ▼
 ┌──────────────────────┐   env.crypto().ml_dsa_65_verify(...)   (CAP-0087)
 │ attestation-registry │   stores newest verdict per (scanner, asset)
 │      (Soroban)       │   check(scanner, asset, max_age) → 0 safe | 1 exposed | 2 unknown
 └──────────────────────┘
```

**Capabilities checked**

| Capability | Classic path | Threshold | Through the SAC admin |
|---|---|---|---|
| take over issuer | SetOptions (signers, thresholds) | high | — |
| mint | Payment from issuer | medium | `mint` |
| freeze | SetTrustLineFlags (needs `AUTH_REVOCABLE`) | low | `set_authorized` |
| clawback | Clawback (needs `AUTH_CLAWBACK_ENABLED`) | medium | `clawback` |
| change SAC admin | — | — | `set_admin` |

**Verdicts.** `EXPOSED` if any capability is forgeable with Ed25519 alone. `UNKNOWN` if any path runs through something not traced (for example a contract admin). `SAFE` only when every path is closed. The scanner never reports SAFE over an unknown.

**Why trust the verdict on chain?** The registry does not trust whoever submits the transaction. It verifies an ML-DSA-65 signature from a registered scanner key, so the attestation itself is post-quantum: a quantum attacker who forges the relayer's Ed25519 key still cannot forge a verdict. The signed message binds the network id, so a testnet verdict cannot be replayed on mainnet, and an older scan can never overwrite a newer one.

## Status

Last checked 19 December 2026. "Working" means it was run, not just written.

| Part | State |
|---|---|
| Authority analysis (issuer + SAC admin as G-address) | Working: unit tested, and run live on testnet USDC (output below) |
| ML-DSA-65 signing, shared test vector with the contract | Working: tested in TypeScript and Rust, and verified on chain by the testnet `attest` below |
| Attestation registry contract | Working: 10 tests against the real Soroban host function; deployed on testnet |
| Reading SAC admin from RPC | Working on testnet: USDC's admin reads as a contract, an undeployed SAC reads as `none`; unit tested |
| Submitting attestations (`register`, `attest`) and reading them (`check`) | Working on testnet, end to end: tx hashes below |
| Rejections on chain (bad signature, replay, other network) | Unit tested only, not yet exercised on testnet |
| Tracing contract admins (OpenZeppelin smart accounts, ML-DSA verifiers) | Not started: reports UNKNOWN (testnet USDC's SAC admin is a contract, so it shows UNKNOWN rows) |
| Mainnet | Not run |
| Web page | Not started |

## Testnet deployment

| | |
|---|---|
| Registry contract | [`CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2`](https://stellar.expert/explorer/testnet/contract/CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2) (wasm hash `622c7722159c68becd07c2180e22e7ca73dd9458c407fbc6c9967fce66f8964d`, built with stellar-cli 30.1.0) |
| Upload wasm | [`3128ba3f1a7f21290aae9c8a6b496152daf7014190ef2e1186d008b71e6edc01`](https://stellar.expert/explorer/testnet/tx/3128ba3f1a7f21290aae9c8a6b496152daf7014190ef2e1186d008b71e6edc01) |
| Deploy | [`302ac5b5c56805fe93bf3aaaeafdf03bbd3e095a7a036ffb6c4021b456710460`](https://stellar.expert/explorer/testnet/tx/302ac5b5c56805fe93bf3aaaeafdf03bbd3e095a7a036ffb6c4021b456710460) |
| `register_scanner` | [`d86a2105ca304a43db9fbe2dd31509f5a1e902a9973fb111da3c976cad59a01c`](https://stellar.expert/explorer/testnet/tx/d86a2105ca304a43db9fbe2dd31509f5a1e902a9973fb111da3c976cad59a01c) |
| `attest` USDC → EXPOSED (ML-DSA-65 verified on chain) | [`1a65f13d0d637927bc93ecb2b7b115b2753b2fcb3f5a383d6ff6b9f736b0dc7d`](https://stellar.expert/explorer/testnet/tx/1a65f13d0d637927bc93ecb2b7b115b2753b2fcb3f5a383d6ff6b9f736b0dc7d) |
| Scanner id (sha256 of its ML-DSA-65 public key) | `ef0d5a0618ac56140512a81979a10c4f4673bb2c1f9766ab20d72cbab53980c7` |

Reading it back with the stellar CLI:

```console
$ stellar contract invoke --id CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2 --network testnet --source relayer -- \
    check --scanner_id ef0d5a0618ac56140512a81979a10c4f4673bb2c1f9766ab20d72cbab53980c7 \
          --subject c8842fe59e4d9243c2219b4a1f73420f19ebcf9cc5779500e3ea67409bba99ec --max_age_ledgers 17280
1

$ stellar contract invoke ... -- latest --scanner_id ef0d…80c7 --subject c884…99ec
{"recorded_ledger":6333412,"report_hash":"69c713c723f97f02dcb7a714779af24397f64418d444af0a3185f61fb2242782","scanned_ledger":6333410,"verdict":1}
```

`1` is EXPOSED. The subject is `sha256("USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")`. The same call returns `2` (UNKNOWN) for an asset with no attestation, and for this one with `--max_age_ledgers 0`, because the verdict is then too old.

### Sample scan: testnet USDC

```console
$ npm run scan -- USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 --network testnet

USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5  (testnet, ledger 6333410)
SAC CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA

Verdict: EXPOSED

  FORGEABLE take_over_issuer  Forging the Ed25519 signers alone reaches the high threshold
            └ issuer GBBD4…FLA5
            └ high threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBBD4…FLA5)
  FORGEABLE mint              Forging the Ed25519 signers alone reaches the med threshold
            └ issuer GBBD4…FLA5
            └ med threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBBD4…FLA5)
  FORGEABLE freeze            Forging the Ed25519 signers alone reaches the low threshold
            └ issuer GBBD4…FLA5
            └ low threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBBD4…FLA5)
  UNKNOWN   mint              SAC admin is a contract; its authorisation rules are not traced yet
            └ SAC admin contract CCELI…UWSB
  UNKNOWN   change_sac_admin  SAC admin is a contract; its authorisation rules are not traced yet
            └ SAC admin contract CCELI…UWSB
  UNKNOWN   freeze            SAC admin is a contract; its authorisation rules are not traced yet
            └ SAC admin contract CCELI…UWSB
```

Testnet USDC's issuer is a single Ed25519 key, so it is EXPOSED whatever its SAC admin turns out to be. The SAC admin (`CCELIKMY7RQ3BQERWSOQHLIVYC5E3UHLTLDYIO2NVS5XGFEXYER5UWSB`) is a contract, which the scanner does not trace yet.

## How to run

Requirements: Node 20+, Rust with the `wasm32v1-none` target (`rustup target add wasm32v1-none`), and [stellar-cli](https://developers.stellar.org/docs/tools/cli) v30+ (`cargo install stellar-cli --locked` if there is no binary for your platform).

```bash
# scanner
cd scanner
npm ci
npm test
npm run scan -- USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 --network testnet

# contract
cd ..
cargo test
stellar contract build
```

Deploy and attest on testnet:

```bash
stellar keys generate relayer --network testnet --fund
stellar contract deploy --wasm target/wasm32v1-none/release/attestation_registry.wasm \
  --source relayer --network testnet            # prints REGISTRY_ID

cd scanner
export REGISTRY_ID=C...  RELAYER_SECRET=$(stellar keys show relayer)
npm run cli -- keygen                            # ML-DSA-65 key in .weakest-signer/ (git-ignored)
npm run cli -- register --network testnet
npm run cli -- attest CODE:ISSUER --network testnet
```

Read a verdict:

```bash
stellar contract invoke --id $REGISTRY_ID --network testnet --source relayer -- \
  check --scanner_id <hex> --subject $(printf '%s' 'CODE:ISSUER' | sha256sum | cut -d' ' -f1) --max_age_ledgers 17280
```

## Repository layout

```
contracts/attestation-registry/   Soroban contract (Rust) and the shared test vector
scanner/src/authority.ts          the analysis: pure functions, start here
scanner/src/attest.ts             ML-DSA-65 message format and signing
scanner/src/horizon.ts, sac.ts    reading issuer accounts and SAC admins
scanner/src/cli.ts                scan / keygen / register / attest
scanner/scripts/gen-vector.ts     regenerates the vector the Rust tests use
docs/threat-model.md              what the verdict does and does not claim
```

## Limits, stated plainly

- A verdict covers asset authority only. It does not say holders' accounts, validators, bridges or anchors are safe.
- Hash (`sha256_hash`) and pre-authorised transaction signers are treated as not forgeable by Shor's algorithm.
- The on-chain ML-DSA host function relies on the RustCrypto `ml-dsa` crate, which has not been independently audited. Nothing here is audited.

## License

MIT
