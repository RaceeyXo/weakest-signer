# Notes for coding agents (Claude Code and others)

Read README.md first. This file is the working plan for the hackathon.

## Hard constraints

- **Deadline: 29 December 2026, 20:00 UTC (21:00 Lagos).** Submit by the 28th.
- Judges clone and run it. Score: working product 30, innovation 25, market fit 25, code quality 20. Only work done 14–29 Dec counts. Anything unconfirmed counts as not done, so keep the README Status table honest.
- Every verdict must err toward `UNKNOWN`, never toward `SAFE`.
- Never commit `.weakest-signer/` (the ML-DSA seed) or any `S...` secret.

## Invariants: break these and the tests should fail

1. The signed message layout in `scanner/src/attest.ts` (`buildMessage`) and `contracts/attestation-registry/src/lib.rs` (`message`) are identical: `WSv1 ‖ subject(32) ‖ report_hash(32) ‖ verdict u32 BE ‖ scanned_ledger u32 BE ‖ network_id(32)`, context `weakest-signer`.
2. If you change either, run `cd scanner && npm run gen-vector`, then `npm test` and `cargo test` from the root.
3. `scanner/src/authority.ts` stays pure (no network). Add a test there for every new rule.
4. Contract admins and verifiers are trusted only by wasm hash, and a contract can make a verdict EXPOSED or UNKNOWN but never SAFE on its own.
5. `scanner/src/keycount.ts` stays pure. Untraced authority gives a range (`min` < `max`, or `max: null`), never an exact count.

## Commands

```bash
cd scanner && npm test && npm run typecheck
cargo test
stellar contract build          # plain cargo needs STELLAR_CLI_VERSION set; use the CLI
```

## Plan

### Day 1–2 (Dec 18–19): make it real on testnet
- [x] Install stellar-cli 30, `stellar contract build`, deploy the registry to testnet, put the contract ID in README.
- [x] Run `scan` against testnet USDC (`USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5`). Fix `sac.ts` if the instance read or the "not found" detection is wrong; `readSacAdmin` has never run against a live RPC.
- [x] `keygen`, `register`, `attest` end to end. Record tx hashes in README.
- [x] Exercise a rejection on testnet: tampered ML-DSA signature and unregistered scanner rejected by the live registry (in simulation, so no failed tx; see README).
- [ ] Replay an older signed scan on testnet (`NotNewer`) and a cross-network replay.

### Day 3–5 (Dec 20–22): trace contract admins (the innovation)
- [x] When the SAC admin is a contract, identify OpenZeppelin `stellar-accounts` smart accounts (v0.8) and read their context rules and signers. (`src/smart_account.ts`; layout unchanged in v0.9.0-rc.1.)
- [~] Classify a signer as `ml_dsa` when its verifier contract is a known ML-DSA verifier (pinned in `src/verifiers.ts`, by wasm hash only). Pinned: nido ML-DSA-65 verifier, OZ ed25519 example. Still to find and pin: Bellwether, Starseal, Woxie, Perch (no public source or deployment found on 19 Dec).
- [x] A rule is forgeable only if every signer it requires is Shor-vulnerable. Modelled as `SacAdmin` kinds `smart_account` and `managed`, tested in `authority.test.ts`.
- [~] Recognise role-gated admin contracts and follow the minter. Done for Circle `FiatTokenAdmin` (testnet USDC, EURC) and the M0 MGUSD Minter Gateway (testnet TMGUSD) in `src/profiles.ts`. Still to profile: the unprofiled testnet admins `3f50f7eb148a…` (PYUSD) and `dff84c2723ec…` (TMGUSD `GDXJ…`).
- [x] Anything else stays `UNKNOWN` with a reason.
- [ ] Lift the "never SAFE through a contract" cap only with a reproducible build of the admin's wasm (rebuild from source, compare hashes).
- [ ] Trace OZ policies (simple/weighted threshold) instead of reporting UNKNOWN.

### Day 6–8 (Dec 23–25): something people use
- [x] Batch mode: `scan-many assets.txt` producing a table. Testnet (15 assets) and mainnet (12) in `results/`. Behind an HTTPS proxy, set `NODE_USE_ENV_PROXY=1`.
- [x] Lead with the key count: "how many stolen keys does it take to print this token?" (`src/keycount.ts`); quantum risk is the second question.
- [x] Profile the mainnet admin contracts: PYUSD (`src/paxos.ts`), USDT0, USDY, USTRY and CETES (`src/layerzero.ts`), with the bridges and the OneSig multisig behind them. `checks/admin-bytecode/run.sh` runs the deployed LayerZero bytecode against the rules; run it after changing `src/layerzero.ts`.
- [ ] Trace LayerZero message verification (the verifier set behind each bridge), which keeps five mint counts at "at most".
- [x] A web page (static, Vite or plain HTML) that takes `CODE:ISSUER`, shows the authority path as a small tree, and shows the on-chain attestation if one exists. (`web/`; checked in headless Chromium against testnet. Deployed by `.github/workflows/pages.yml` once Pages is enabled.)
- [x] A migration hint per finding: e.g. "close the issuer path, set SAC admin to an ML-DSA smart account" with the exact operations. (`Finding.remedy` set in `authority.ts`, rendered by `src/migrate.ts`; in `scan`, the page and the JSON reports. The lock command was run on a throwaway testnet issuer; the rest is not executed.)

### Day 9–10 (Dec 26–28): judges
- [x] Example consumer: `contracts/demo-pool` refuses collateral when `check() != 0`. `npm run demo:pool` runs it on testnet from nothing. If the pool contract changes, rebuild, run once with `-- --wasm FILE`, and update `POOL_WASM_HASH` in `scanner/scripts/pool-demo.ts`.
- [ ] README: screenshots, contract ID, tx hashes, honest Status table. Optional 2-minute video.
- [ ] Submit on DoraHacks.

## Background

- CAP-0087: `verify_sig_ml_dsa_{44,65,87}`; SDK: `env.crypto().ml_dsa_65_verify(&pk, &msg, &sig, &ctx)`. Pure FIPS 204 with context; traps on failure.
- ML-DSA-65: public key 1952 bytes, signature 3309 bytes.
- Classic accounts cannot hold ML-DSA signers until Stage 2 of the Quantum Preparedness Plan (Q1 2027). When that ships, map the new Horizon signer type in `horizon.ts` `signerKind` to `ml_dsa`.
- SAC admin starts as the issuer; only the current admin can `set_admin`. A safe pattern: `set_admin` to an ML-DSA smart account, then fully lock the issuer (master weight 0 and no other signers able to meet thresholds).
