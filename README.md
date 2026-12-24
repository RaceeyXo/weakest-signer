# Weakest Signer

**How many stolen keys does it take to print this token?**

**Try it live: [weakest-signer.vercel.app](https://weakest-signer.vercel.app)** (scans mainnet and testnet in your browser)

![Scanning mainnet USDT0: at most 3 stolen keys to mint](docs/img/web-usdt0.png)

Every Stellar asset has someone who can **mint, freeze, claw back or take over** it. Weakest Signer follows that authority from the issuer account, through the Stellar Asset Contract admin and the contracts and smart accounts behind it, down to actual keys, and reports the smallest number of keys whose theft is enough.

Real mainnet answers, 24 December 2026 ([all 12](results/mainnet/README.md)):

| Asset | Stolen keys needed to mint | Forgeable by a quantum computer? |
|---|---|---|
| AQUA, SHX | **no key can** (issuer locked) | no |
| EURC, yXLM | **2 keys** | yes |
| USDC | **at most 2 keys** | yes |
| BENJI, MGUSD | **1 key** | yes |
| USDY, PYUSD | **at most 1 key** | yes |
| USTRY, CETES, USDT0 | **at most 3 keys** | yes |

"At most" means part of the authority runs through something the scanner could not trace, so it might take fewer. These are on-chain signing keys: an issuer can split one key among several people off chain (MPC, hardware custody), which the ledger does not show. A low number is a question to ask the issuer, not proof of poor security.

The second question is whether those keys survive a quantum computer. A wallet can be quantum-safe while the token inside it is not. Weakest Signer flags every capability reachable by forging only quantum-vulnerable signatures, and can publish that verdict **on chain, signed with ML-DSA-65 and verified by Soroban's own post-quantum host function** (Protocol 30), so a lending pool or wallet can check an asset before accepting it.

Built for [Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit) (14–29 December 2026).

## Who it is for

- **Lending and DeFi teams** deciding which assets to accept as collateral: how many keys stand between a thief and unlimited supply. On chain, one `check()` call returns the quantum verdict: SAFE, EXPOSED or UNKNOWN.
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

**Key count.** For each capability the scanner builds an and/or formula over keys (signer weights and thresholds, role holders, smart-account rules) and searches for the smallest set of distinct keys that satisfies it (`scanner/src/keycount.ts`). The easiest route wins, a key shared by two roles counts once, and reaching a lower high threshold counts as a way past a higher medium one. Untraced parts are assumed useless for the upper bound and free for the lower bound, so an unknown never turns into an exact number. The key count is in the report, not in the on-chain attestation, which carries the quantum verdict and the report hash.

**Quantum verdicts.** `EXPOSED` if any capability is forgeable with quantum-vulnerable keys alone (Ed25519, secp256r1, secp256k1). `UNKNOWN` if any path runs through something not traced. `SAFE` only when every path is closed. The scanner never reports SAFE over an unknown.

**Tracing contract admins.** When the SAC admin is a contract, the scanner follows it to the keys behind it:

- **Role-gated admin contracts**, matched by **wasm hash** (never by name) to a profile written from the contract's published source (`scanner/src/profiles.ts`). For example, Circle's `FiatTokenAdmin` holds testnet USDC's SAC admin. Its `admin` role can `upgrade` the contract, which reaches every capability. The owner, `minter_asset_controller` and `blocklister` reach mint or freeze. Pending role transfers and the paused state are read too. Storage that the source does not explain leaves the contract untraced.
- **The mainnet admins of USDT0, USDY, USTRY, CETES (LayerZero `SACManager`) and PYUSD (Paxos token admin)** keep their role members in persistent storage. The scanner reads every member of every role, and whoever can grant a role to themselves (`scanner/src/roles.ts`).
- **Contracts that hold a role** are followed too (`scanner/src/layerzero.ts`). A LayerZero bridge can mint each of these five tokens, and the bridge's owner can replace its code. USDT0's bridge and admin contract both belong to one OneSig multisig: 3 of 5 secp256k1 keys. The bridge also mints on messages that LayerZero's verifiers approve. Those are not traced, so these five mint counts stay "at most".
- **OpenZeppelin smart accounts** (stellar-accounts v0.8 layout), recognised by their storage. Every context rule is read and judged the way `do_check_auth` does: the caller picks one live rule for the call (Default, the target contract, or the account itself), and a rule without policies needs every signer. `External` signers are classified only by their **verifier's wasm hash**, from a pinned list (`scanner/src/verifiers.ts`).
- A capability is forgeable through a contract if any route to it is. A route through something untraced is unknown. A contract can turn a verdict EXPOSED or UNKNOWN, but **never SAFE on its own**: profiles and the account layout are read from published source, not from a build verified against the deployed wasm. So "the SAC admin is an ML-DSA smart account and the issuer is locked" reads UNKNOWN, with the reason shown, until reproducible-build checks exist.

**Why trust the verdict on chain?** The registry does not trust whoever submits the transaction. It verifies an ML-DSA-65 signature from a registered scanner key, so the attestation itself is post-quantum: a quantum attacker who forges the relayer's Ed25519 key still cannot forge a verdict. The signed message binds the network id, so a testnet verdict cannot be replayed on mainnet, and an older scan can never overwrite a newer one.

## Demo: a lending pool that asks first

`contracts/demo-pool` is an example of the registry's customer: a small lending pool that calls `check()` before it takes collateral. To see it work on testnet, from nothing, in about a minute (no keys, no CLI, nothing to build):

```bash
cd scanner && npm ci && npm run demo:pool
```

It issues two tokens that differ in one thing: LOCKED's issuer has given up its key, and WEAK's issuer still has one. The real scanner scans both, a new ML-DSA key signs the verdicts, the registry verifies them on chain, and a new pool that trusts that key decides. One run, on 23 December 2026:

| Step | Result | Transaction |
|---|---|---|
| Remove LOCKED's only issuer key | | [`447464e6…`](https://stellar.expert/explorer/testnet/tx/447464e6d0cb49b5cc439bed475437a3bb65847d6e00aae017ed7662c32f1c59) |
| Attest LOCKED | SAFE: no key can mint | [`29a0ad54…`](https://stellar.expert/explorer/testnet/tx/29a0ad54805eff6292bf5a67900a4330483992e39bb5f8b4564d6d0780728766) |
| Attest WEAK | EXPOSED: 1 key can mint | [`554fa969…`](https://stellar.expert/explorer/testnet/tx/554fa969aa13e06e49133994d523c1a30f5e72067a6843f713e9f01956d26800) |
| Deposit 1000 LOCKED | **accepted** | [`32ffb75c…`](https://stellar.expert/explorer/testnet/tx/32ffb75ce19fbc775b7912e094b3ce6455b7a0e6d995429e704c19243af9fd72) |
| Borrow 500 XLM against it | **accepted** | [`b8074606…`](https://stellar.expert/explorer/testnet/tx/b807460692985fabf7e701e8c1427a0965457b4e464ba7630128f2e8be0f260e) |
| Deposit 1000 WEAK | **refused**, `CollateralExposed` | [`9952f015…`](https://stellar.expert/explorer/testnet/tx/9952f01506e120d3a7afc85e696ef3de792fcd7a018fdd902d0c88317f16baa2) |
| Deposit testnet USDC, never scanned by this key | **refused**, `CollateralUnknown` | simulated only |

Pool [`CCA46VC2ZM6HSZB3OU44EQIHSIBN6QUUUBMMDA2S4GKKKMYZ6J7WSDJC`](https://stellar.expert/explorer/testnet/contract/CCA46VC2ZM6HSZB3OU44EQIHSIBN6QUUUBMMDA2S4GKKKMYZ6J7WSDJC), scanner `1b27deca…`, assets `LOCKED:GCVVZUWJHEDXGP4UIJ74KQAKXQK5724DTUQ5Y7HUM6RLBXVHF3CGNBKC` and `WEAK:GC5HHZVMNUSEMQCXEYOJGDZ2VAJTLW4B6DRO3QX7M5GJLABIQUSCOTLP`. A refused call normally stops in simulation; the script sends the WEAK deposit anyway so that there is a failed transaction to look at.

What an integrator should copy from it:

- **Derive, do not accept.** The caller names a classic asset (code and issuer); the pool computes the token contract and the attested subject from those. A verdict about one asset can never bring in another token.
- **Unknown is a no.** Never scanned, undecided and too old are all refused.
- **Check again when lending**, because a verdict can change after the deposit.
- **Never gate the exit.** `repay` and `withdraw` ignore the verdict, so it cannot trap anyone's funds.

It is not a real lending market: one unit of collateral counts as one unit of XLM, and there is no price feed, interest or liquidation. The scanner key is discarded when the script ends, so each run's verdicts run out after about 30 days (the pool's `max_age_ledgers`); run it again for a fresh pool. This scanner key is not the project scanner listed below.

## Status

Last checked 24 December 2026. "Working" means it was run, not just written.

| Part | State |
|---|---|
| Key count (fewest stolen keys per capability) | Working: unit tested, and run live on 12 mainnet and 15 testnet assets. Smart-account policies, unprofiled admin contracts, LayerZero message verification and unpinned verifiers are untraced, so those counts are "at most" or "not known" |
| Authority analysis (issuer + SAC admin as G-address) | Working: unit tested, and run live on testnet (outputs below) |
| ML-DSA-65 signing, shared test vector with the contract | Working: tested in TypeScript and Rust, and verified on chain by the testnet `attest` calls below |
| Attestation registry contract | Working: 10 tests against the real Soroban host function; deployed on testnet |
| Reading SAC admin from RPC | Working on testnet: a contract admin, a smart-account admin and an undeployed SAC (`none`) all read correctly; unit tested |
| Submitting attestations (`register`, `attest`) and reading them (`check`) | Working on testnet, end to end: tx hashes below |
| Demo lending pool (`contracts/demo-pool`) | Working: 10 tests with the real registry and real ML-DSA signatures; run twice end to end on testnet with `npm run demo:pool`. A demonstration, not a lending market |
| Rejections on chain | Tampered ML-DSA signature and unregistered scanner: rejected live on testnet (in simulation, so there is no failed tx). Replay of an older scan and wrong network: unit tested only |
| Tracing role-gated admin contracts | Working for Circle `FiatTokenAdmin` (testnet USDC and EURC), the M0 MGUSD Minter Gateway (testnet TMGUSD), LayerZero `SACManager` (mainnet USDT0, USDY, USTRY, CETES) and the Paxos token admin (mainnet PYUSD): unit tested and run live. Any other admin contract (e.g. testnet PYUSD's admin) reports its findings as UNKNOWN with the wasm hash |
| Tracing contracts that hold a role | Working for the LayerZero bridges of the five mainnet tokens above and the OneSig multisig behind USDT0: unit tested and run live. OneSig's own Stellar source is not published, so its count is "at most" |
| Profiles checked against the deployed bytecode | LayerZero: `checks/admin-bytecode/run.sh` downloads 8 mainnet contracts by hash and runs them locally. 9 tests pass, including 3 stolen OneSig keys taking USDT0's minter role and 2 failing to. Paxos: a local build of the source differs from the mainnet code only in the numbering of two functions, compared by hand on 24 December. These checks cover the role rules, not every function, and are not part of CI |
| Tracing OpenZeppelin smart accounts | Working: unit tested, and run live on two testnet accounts (ML-DSA signer → UNKNOWN, Ed25519 signer → EXPOSED) |
| ML-DSA / Ed25519 verifiers | 2 pinned by wasm hash, both seen on testnet: nido ML-DSA-65 verifier, OpenZeppelin ed25519 example. Not found: Bellwether, Starseal, Woxie, Perch |
| Smart-account policies (thresholds, spending limits) | Not traced: a rule with policies reports UNKNOWN |
| SAFE through a contract admin | Deliberately never: needs reproducible-build verification of the admin's wasm |
| Batch mode (`scan-many`) | Working: 15 testnet assets scanned, reports and table in [`results/testnet/`](results/testnet/README.md) |
| Mainnet | Scanning works: 12 assets, reports in [`results/mainnet/`](results/mainnet/README.md). The registry is not deployed there, so there are no mainnet attestations |
| Web page (`web/`) | Live at [weakest-signer.vercel.app](https://weakest-signer.vercel.app), checked there on 24 December with a mainnet USDT0 scan. Also checked in headless Chromium against live mainnet (USDC, AQUA, BENJI) and testnet (USDC, with its attestation). Vercel redeploys it on every push to main |
| Migration hints | Working: every open or untraced finding carries a structured remedy, turned into an ordered plan with stellar-cli commands and role calls named from the admin contracts' sources. Printed by `scan`, shown on the page, stored in the JSON reports; unit tested. The issuer-lock command was run as printed on a throwaway 2-of-3 testnet issuer ([`c6bc0fd8…`](https://stellar.expert/explorer/testnet/tx/c6bc0fd8c137a70f5bfebee6ad559ad0359726bc10bf21d66cdcc8555cfec9eb)); the other steps have not been executed |
| Reading attestations without a key | Working: the page and `src/registry.ts` read `Latest(scanner, subject)` straight from ledger storage and apply the same rule as `check`; unit tested and read live (USDC → EXPOSED, WSPQ → UNKNOWN, AQUA → none) |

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

`1` is EXPOSED. The `latest` output is from the first attestation; USDC has since been re-attested twice (`f2cae794…` with the traced report, then `1fba9937…`, see Fresh attestations), and `latest` returns the newest. The subject is `sha256("USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")`. The same call returns `2` (UNKNOWN) for an asset with no attestation, and for this one with `--max_age_ledgers 0`, because the verdict is then too old.

### Sample scan: testnet USDC

The path analysis from a 21 December scan. Scans now print the key count above it.

```console
$ npm run scan -- USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 --network testnet

USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5  (testnet, ledger 6339243)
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
  FORGEABLE mint              Forging the Ed25519 signers alone reaches the med threshold (3 of 5 routes forgeable)
            └ SAC admin Circle FiatTokenAdmin CCELI…UWSB
            └ role "admin" → upgrade (replaces the contract code)
            └ held by GBPC3…OL7C
            └ med threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBPC3…OL7C)
  FORGEABLE change_sac_admin  Forging the Ed25519 signers alone reaches the med threshold (1 of 1 routes forgeable)
            └ SAC admin Circle FiatTokenAdmin CCELI…UWSB
            └ role "admin" → upgrade (replaces the contract code)
            └ held by GBPC3…OL7C
            └ med threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBPC3…OL7C)
  FORGEABLE freeze            Forging the Ed25519 signers alone reaches the med threshold (3 of 3 routes forgeable)
            └ SAC admin Circle FiatTokenAdmin CCELI…UWSB
            └ role "admin" → upgrade (replaces the contract code)
            └ held by GBPC3…OL7C
            └ med threshold needs weight 1
            └ quantum-vulnerable weight 1 of 1 (GBPC3…OL7C)
```

The issuer is a single Ed25519 key. The SAC admin is Circle's `FiatTokenAdmin` contract (`CCELIKMY…UWSB`, wasm `aba81900…`), and its `admin` role, which can upgrade the contract, is held by another single Ed25519 key (`GBPC3…OL7C`). Mint has five routes: three are forgeable (admin, owner, minter_asset_controller), and the two registered minters are contracts that are not traced. Re-attested on chain: [`f2cae794…`](https://stellar.expert/explorer/testnet/tx/f2cae794b1def0e79b0020016a9a0a5eb8e0d55fe9bc009822ffd98c96e7eadb).

### Smart-account admins on testnet

Two assets made for this test. Each issuer handed its SAC admin to an OpenZeppelin smart account (the unmodified multisig example, wasm `f9681a9a…`, already on testnet) and was then locked (master weight 0).

| | WSPQ | WSED |
|---|---|---|
| Asset | `WSPQ:GAYDXRPI66XIL3F4MZFBXN3QS62JDSL5NEDDYFGGLABD535XWXJ6WSM5` | `WSED:GB7JCUO3KNGSHSN6S3IAIHU44XNPXXGYQWQ7SLD7HSE35IUXR4ZSZG4P` |
| SAC admin | smart account `CBFGTQBGOPFN6V7EWZ5D74SMWEPIPA2CWMWCVCB3SZNXMNBVVH4BTRDW`, one Default rule with one ML-DSA-65 signer (verifier `CDV5D…ZQ7G`). The ML-DSA secret key was discarded: nobody can sign | smart account `CCOT3IRVKULBMCNXUIZEFSB34VY6JB4ZOJXPZAM3YD6653T6MMUKXQ6W`, one Default rule delegating to Ed25519 account `GATZR…KCGI` |
| Deploy account | [`c231d9ea…`](https://stellar.expert/explorer/testnet/tx/c231d9ea710c7935935993ffaa0720bbe47ca1db3786825e570e38fde0e50e50) | [`8ca39704…`](https://stellar.expert/explorer/testnet/tx/8ca39704ccda634008437a939ffaf00be5037f0fa4f784c6741e678136131936) |
| `set_admin` to the account | [`33c16fe5…`](https://stellar.expert/explorer/testnet/tx/33c16fe5444905551cb107d4fca31812eef0fd89d6f611283c4988bd2a33b40b) | [`b23ae628…`](https://stellar.expert/explorer/testnet/tx/b23ae6284c7a5a5bd59f6a287d76f0c61b85c269b950d0d8824ca8831750c95d) |
| Lock issuer | [`036509d9…`](https://stellar.expert/explorer/testnet/tx/036509d9f44cbb6043d3bf1015e87b46d20c02b7405b88961e6f639cf598d92e) | [`e99363a8…`](https://stellar.expert/explorer/testnet/tx/e99363a83090208e49ea5010b4c51c3a84d014b4ed0adabee7b71b453fb37ab3) |
| Verdict | **UNKNOWN**: every rule needs an ML-DSA signer, but a smart account never yields SAFE on its own | **EXPOSED**: mint and change_sac_admin are forgeable |
| `attest` | [`b99373b8…`](https://stellar.expert/explorer/testnet/tx/b99373b85eede04f54517a626a09c9e2d0cb3e36bb47c772b0fe4304277c74a3) | [`43165b33…`](https://stellar.expert/explorer/testnet/tx/43165b3347d9b6cf680faedca1e734cd6fb3dd863fac210b65e80bb411a654b8) |

```console
$ npm run scan -- WSPQ:GAYDXRPI66XIL3F4MZFBXN3QS62JDSL5NEDDYFGGLABD535XWXJ6WSM5 --network testnet

WSPQ:GAYDXRPI66XIL3F4MZFBXN3QS62JDSL5NEDDYFGGLABD535XWXJ6WSM5  (testnet, ledger 6339243)
SAC CANDVWWDUUTHSJNGJPKMYH56KES5ZQVGN3XZT4RRWS4FBEE23VNRH5JK

Verdict: UNKNOWN

  ok        take_over_issuer  issuer is locked at the high threshold: no set of signers can reach it
            └ issuer GAYDX…WSM5
            └ high threshold needs weight 1
            └ quantum-vulnerable weight 0 of 0
  ok        mint              issuer is locked at the med threshold: no set of signers can reach it
            └ issuer GAYDX…WSM5
            └ med threshold needs weight 1
            └ quantum-vulnerable weight 0 of 0
  UNKNOWN   mint              Every applicable rule needs a signer Shor cannot forge, but the account code (wasm f9681a9a6fda…) is recognised by storage layout, not a verified build
            └ smart account CBFGT…TRDW
            └ 1 applicable rules, all closed:
            └ rule 0 "pq-admin"
            └ ML-DSA key via verifier CDV5D…ZQ7G
  UNKNOWN   change_sac_admin  Every applicable rule needs a signer Shor cannot forge, but the account code (wasm f9681a9a6fda…) is recognised by storage layout, not a verified build
            └ smart account CBFGT…TRDW
            └ 1 applicable rules, all closed:
            └ rule 0 "pq-admin"
            └ ML-DSA key via verifier CDV5D…ZQ7G
```

### Rejected on testnet

Both attempts below were rejected by the deployed registry when simulated, and `check` for USDC still returned `1` afterwards:

- `attest` claiming SAFE for USDC with a random 3309-byte signature → `Error(Crypto, InvalidInput): [malformed signature, ML_DSA_65] … failed host function call: verify_sig_ml_dsa_65`
- `attest` from an unregistered scanner id → `Error(Contract, #1)` (`UnknownScanner`)

## Batch scan of testnet

`npm run cli -- scan-many ../assets/testnet.txt --network testnet --out ../results/testnet` scans 15 assets (last run 23 December 2026). Apart from our two fixtures, the issuers were picked as the most-held issuer of each code on testnet Horizon, so a label like "testnet EURC" says what the asset is called, not who runs it.

- 14 of 15 are **EXPOSED**; the only exception is the WSPQ fixture (**UNKNOWN**, ML-DSA-only admin).
- 5 assets (SRT, AQUA, USDT, BTC, BENJI) still have the issuer itself as SAC admin, so the issuer's Ed25519 signers reach every capability through both the classic and the SAC path.
- 3 assets (yUSDC, ARST, NGNC) have no SAC deployed: only the classic issuer path exists, and its signers are Ed25519.
- 2 assets (testnet PYUSD, the second TMGUSD) use admin contracts with no profile yet (wasm `3f50f7eb148a…` and `dff84c2723ec…`); their SAC-admin findings are UNKNOWN, but the classic issuer path already makes them EXPOSED.

Full table: [`results/testnet/README.md`](results/testnet/README.md); one JSON report per asset next to it.

## Fresh attestations (21 Dec 2026)

Attested with the 21 December scanner. Reports have since moved to schema v2 (they carry key counts), so a report produced today hashes differently from these. Read back with the keyless reader at ledger ~6369070, `check(max_age 17280)` returns the attested verdict for all four.

| Asset | Verdict | `attest` tx |
|---|---|---|
| USDC | EXPOSED | [`1fba9937…`](https://stellar.expert/explorer/testnet/tx/1fba9937580111838ada29274d84700f0a30b9608d90ea983ffa19e9eb7c673a) |
| WSPQ | UNKNOWN | [`6e92bbe9…`](https://stellar.expert/explorer/testnet/tx/6e92bbe92115dfb2c6f851a821323718e405a35c1c78883460d99b3cfde0d7dd) |
| WSED | EXPOSED | [`b3a79ad5…`](https://stellar.expert/explorer/testnet/tx/b3a79ad577b531f0e43b2980f5b57bc87399c5844f7b1c17f497dbf53d88cdf1) |
| TMGUSD (`GB7Z…CPGY`) | EXPOSED | [`4d5d4c9a…`](https://stellar.expert/explorer/testnet/tx/4d5d4c9a3e8e2ef6484a4dbbe41f3f94d4cde2464850df930c6a3fb8644df348) |

## Migration plan

For every path that is open or untraced, the scan says what would close it. Role rotations and SAC-admin moves come first, then the issuer account, where it gives two options:

- **Wait for Stage 2** of Stellar's Quantum Preparedness Plan (SDF plans it for Q1 2027), then add a post-quantum signer to the existing issuer. The issuer stays usable.
- **Lock the issuer for good**, only if it must never act again. All signers are removed in one transaction. Removing them one at a time strands a multisig issuer half way: on a 2-of-4 testnet account the fourth removal failed with `tx_bad_auth`, because the one key left could no longer meet the threshold.

For testnet USDC it also lists Circle's own two-step calls (`transfer_admin` / `accept_admin`, `transfer_ownership` / `accept_ownership`, `update_minter_asset_controller`, `update_blocklister`). For an OpenZeppelin smart account it names the rule and the `add_signer` / `remove_signer` calls. It is a checklist to review, not a script: none of it has been run against a real asset.

## Web page

`web/` is a static page that runs the scanner's own analysis code in the browser. It opens with the committed mainnet results grouped by key count (read from `results/mainnet` at build time, with their date); pointing at a token shows its lock (each ring is one key that has to be stolen, broken rings mean at most, a sealed sphere means no key can) and clicking it scans it live. Or pick mainnet or testnet and enter `CODE:ISSUER`. It leads with the number of stolen keys it takes to mint, then the quantum verdict, each capability's authority paths as a tree, the migration plan and, on testnet, the newest attestation from the project scanner in the registry, with what `check()` would return for it. Links of the form `#mainnet:CODE:ISSUER` (or `#CODE:ISSUER` for testnet) scan on open.

![The page showing mainnet USDC: at most 2 stolen keys to mint, 1 to freeze](docs/img/web-usdc.png)

```bash
cd scanner && npm ci && cd ../web && npm ci   # the page reuses scanner/node_modules
npm run dev                                   # or: npm run build → web/dist, any static host
```

Hosting: the page runs on Vercel. `vercel.json` and `web/vercel.json` hold the build settings for Vercel, so importing the repo works with the root directory set to either the repo root or `web` (with files outside the root directory included, the default). Alternatively, `.github/workflows/pages.yml` builds `web/` and publishes it to GitHub Pages (expected at `https://raceeyxo.github.io/weakest-signer/` once Pages is enabled with source "GitHub Actions").

## How to run

Requirements: Node 20+, Rust with the `wasm32v1-none` target (`rustup target add wasm32v1-none`), and [stellar-cli](https://developers.stellar.org/docs/tools/cli) v30+ (`cargo install stellar-cli --locked` if there is no binary for your platform).

```bash
# scanner
cd scanner
npm ci
npm test
npm run scan -- USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 --network testnet
npm run cli -- scan-many ../assets/testnet.txt --network testnet   # writes ../results/testnet unless --out is given

npm run scan -- USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN --network mainnet   # STELLAR_RPC_URL picks another RPC
npm run demo:pool                                                  # the lending pool demo, on testnet

# contracts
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
contracts/demo-pool/              example consumer: a lending pool that refuses collateral that is not SAFE
scanner/src/authority.ts          the analysis: pure functions, start here
scanner/src/keycount.ts           fewest stolen keys per capability: pure functions
scanner/src/attest.ts             ML-DSA-65 message format and signing
scanner/src/horizon.ts, sac.ts    reading issuer accounts and SAC admins
scanner/src/trace.ts              following a contract SAC admin to the keys behind it
scanner/src/profiles.ts           admin-contract profiles, pinned by wasm hash (Circle FiatTokenAdmin, M0 MGUSD Minter Gateway)
scanner/src/layerzero.ts          LayerZero SACManager, bridge and OneSig profiles
scanner/src/paxos.ts              Paxos token admin profile
scanner/src/roles.ts, storage.ts  reading role lists and storage keys, shared by the profiles
scanner/src/smart_account.ts      reading OpenZeppelin smart-account rules from storage
scanner/src/verifiers.ts          signature verifier contracts, pinned by wasm hash
scanner/src/batch.ts              asset lists and the summary table for scan-many
scanner/src/registry.ts           reading attestations from ledger storage, and check() off chain
scanner/src/tree.ts               findings as one tree per capability (used by the page)
scanner/src/migrate.ts            remedies → ordered migration plan with exact steps
scanner/src/cli.ts                scan / scan-many / keygen / register / attest
assets/                           the mainnet and testnet asset lists
web/                              static page (Vite): scan in the browser, show the tree and the attestation
results/                          committed batch results: README table and one JSON report per asset
scanner/scripts/gen-vector.ts     regenerates the vector the Rust tests use
scanner/scripts/pool-demo.ts      runs the whole story on testnet with throwaway keys
checks/admin-bytecode/            runs the mainnet LayerZero contracts locally against the profile rules
docs/threat-model.md              what the verdict does and does not claim
```

## Limits, stated plainly

- A key count is about signing keys on chain. It cannot see off-chain key splitting, who holds a key, or whether two keys belong to one person.
- A verdict covers asset authority only. It does not say holders' accounts, validators, bridges or anchors are safe.
- Hash (`sha256_hash`) and pre-authorised transaction signers are treated as not forgeable by Shor's algorithm. secp256r1 (WebAuthn/passkey) and secp256k1 (Ethereum-style) signers are treated as forgeable, like Ed25519.
- Contract admins are traced from published source matched to a wasm hash. That match is not a reproducible build, which is why a contract admin can never make a verdict SAFE.
- The on-chain ML-DSA host function relies on the RustCrypto `ml-dsa` crate, which has not been independently audited. Nothing here is audited.

## License

MIT
