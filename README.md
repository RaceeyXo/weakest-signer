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

| Part | State |
|---|---|
| Authority analysis (issuer + SAC admin as G-address) | Working, unit tested |
| ML-DSA-65 signing, shared test vector with the contract | Working, tested in both TypeScript and Rust |
| Attestation registry contract | Working, 10 tests against the real Soroban host function |
| Reading SAC admin from RPC | Written, **not yet run against testnet** |
| Submitting attestations | Written, **not yet run against testnet** |
| Tracing contract admins (OpenZeppelin smart accounts, ML-DSA verifiers) | Not started: reports UNKNOWN |
| Web page | Not started |
| Testnet deployment | Not started: contract ID will be listed here |

## How to run

Requirements: Node 20+, Rust with the `wasm32v1-none` target, and [stellar-cli](https://developers.stellar.org/docs/tools/cli) v30+.

```bash
# scanner
cd scanner
npm install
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
npm run cli -- register
npm run cli -- attest CODE:ISSUER --network testnet
```

Read a verdict:

```bash
stellar contract invoke --id $REGISTRY_ID --network testnet -- \
  check --scanner_id <hex> --subject <sha256 of CODE:ISSUER, hex> --max_age_ledgers 17280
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
