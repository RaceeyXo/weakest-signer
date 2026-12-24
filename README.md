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

## Try it

Node 20+ is all you need: no keys, no wallet, nothing to configure.

```bash
git clone https://github.com/RaceeyXo/weakest-signer && cd weakest-signer/scanner && npm ci

# How many stolen keys to print mainnet USDC? (a few seconds)
npm run scan -- USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN --network mainnet

# A lending pool that takes a safe token and refuses a weak one, on testnet (about a minute)
npm run demo:pool
```

Prefer a page? Use [weakest-signer.vercel.app](https://weakest-signer.vercel.app). Contracts and deployment: [How to run](#how-to-run).

## Who it is for

- **Lending and DeFi teams** deciding which assets to accept as collateral: how many keys stand between a thief and unlimited supply. On chain, one `check()` call returns the quantum verdict: SAFE, EXPOSED or UNKNOWN.
- **Token and RWA issuers** preparing for Stellar's Quantum Preparedness Plan (classic-account post-quantum signers, Q1 2027): see exactly which key to migrate first.
- **Auditors and wallets** who want a reproducible, signed record of an asset's authority graph.

## Demo: a lending pool that asks first

`contracts/demo-pool` is an example of the registry's customer: a small lending pool that calls `check()` before it takes collateral. To see it work on testnet, from nothing, in about a minute (no keys, no CLI, nothing to build):

```bash
cd scanner && npm ci && npm run demo:pool
```

It issues two tokens that differ in one thing: LOCKED's issuer has given up its key, and WEAK's issuer still has one. The real scanner scans both, a new ML-DSA key signs the verdicts, the registry verifies them on chain, and a new pool that trusts that key decides. What happens:

| Step | Result |
|---|---|
| Deposit 1000 LOCKED (SAFE: no key can mint) | [**accepted**](https://stellar.expert/explorer/testnet/tx/32ffb75ce19fbc775b7912e094b3ce6455b7a0e6d995429e704c19243af9fd72) |
| Borrow 500 XLM against it | [**accepted**](https://stellar.expert/explorer/testnet/tx/b807460692985fabf7e701e8c1427a0965457b4e464ba7630128f2e8be0f260e) |
| Deposit 1000 WEAK (EXPOSED: 1 key can mint) | [**refused**](https://stellar.expert/explorer/testnet/tx/9952f01506e120d3a7afc85e696ef3de792fcd7a018fdd902d0c88317f16baa2), `CollateralExposed` |
| Deposit testnet USDC, never scanned by this key | **refused**, `CollateralUnknown` (simulated) |

Links are from a run on 23 December 2026; [every transaction of that run](docs/testnet.md#lending-pool-run-23-dec-2026).

What an integrator should copy from it:

- **Derive, do not accept.** The caller names a classic asset (code and issuer); the pool computes the token contract and the attested subject from those. A verdict about one asset can never bring in another token.
- **Unknown is a no.** Never scanned, undecided and too old are all refused.
- **Check again when lending**, because a verdict can change after the deposit.
- **Never gate the exit.** `repay` and `withdraw` ignore the verdict, so it cannot trap anyone's funds.

It is not a real lending market: one unit of collateral counts as one unit of XLM, and there is no price feed, interest or liquidation. The scanner key is discarded when the script ends, so each run's verdicts run out after about 30 days (the pool's `max_age_ledgers`); run it again for a fresh pool. This scanner key is not the project scanner listed under [On testnet](#on-testnet).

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

**Tracing contract admins.** When the SAC admin is a contract, the scanner follows it to the keys behind it. Contracts are matched by **wasm hash**, never by name, to a profile written from published source: Circle, M0, LayerZero, Paxos and OpenZeppelin smart accounts so far. A contract can turn a verdict EXPOSED or UNKNOWN, but **never SAFE on its own**. Each profile is described in [docs/tracing.md](docs/tracing.md).

**Why trust the verdict on chain?** The registry does not trust whoever submits the transaction. It verifies an ML-DSA-65 signature from a registered scanner key, so the attestation itself is post-quantum: a quantum attacker who forges the relayer's Ed25519 key still cannot forge a verdict. The signed message binds the network id, so a testnet verdict cannot be replayed on mainnet, and an older scan can never overwrite a newer one.

## On testnet

| | |
|---|---|
| Registry contract | [`CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2`](https://stellar.expert/explorer/testnet/contract/CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2) |
| Demo pool | [`CCA46VC2ZM6HSZB3OU44EQIHSIBN6QUUUBMMDA2S4GKKKMYZ6J7WSDJC`](https://stellar.expert/explorer/testnet/contract/CCA46VC2ZM6HSZB3OU44EQIHSIBN6QUUUBMMDA2S4GKKKMYZ6J7WSDJC) |
| Newest USDC verdict, EXPOSED, ML-DSA-65 verified on chain | [`1fba9937…`](https://stellar.expert/explorer/testnet/tx/1fba9937580111838ada29274d84700f0a30b9608d90ea983ffa19e9eb7c673a) |
| Project scanner id | `ef0d5a0618ac56140512a81979a10c4f4673bb2c1f9766ab20d72cbab53980c7` |

All transactions, sample scans, smart-account fixtures and live rejections: [docs/testnet.md](docs/testnet.md).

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
  check --scanner_id <hex> --subject $(printf '%s' 'CODE:ISSUER' | sha256sum | cut -d' ' -f1) --max_age_ledgers 518400
```

## Web page

`web/` is a static page that runs the scanner's own analysis code in the browser. Pick mainnet or testnet, enter `CODE:ISSUER` and it scans live. It leads with the number of stolen keys it takes to mint, then the quantum verdict, each capability's authority paths as a tree, the migration plan and, on testnet, the newest attestation from the project scanner in the registry, with what `check()` would return for it. Links of the form `#mainnet:CODE:ISSUER` (or `#CODE:ISSUER` for testnet) scan on open.

![The page showing mainnet USDC: at most 2 stolen keys to mint, 1 to freeze](docs/img/web-usdc.png)

```bash
cd scanner && npm ci && cd ../web && npm ci   # the page reuses scanner/node_modules
npm run dev                                   # or: npm run build → web/dist, any static host
```

Hosting: the page runs on Vercel. `vercel.json` and `web/vercel.json` hold the build settings for Vercel, so importing the repo works with the root directory set to either the repo root or `web` (with files outside the root directory included, the default). Alternatively, `.github/workflows/pages.yml` builds `web/` and publishes it to GitHub Pages (expected at `https://raceeyxo.github.io/weakest-signer/` once Pages is enabled with source "GitHub Actions").

## Status

Last checked 24 December 2026. "Working" means it was run, not just written.

| Part | State |
|---|---|
| Key count (fewest stolen keys per capability) | Working: unit tested, and run live on 12 mainnet and 15 testnet assets. Smart-account policies, unprofiled admin contracts, LayerZero message verification and unpinned verifiers are untraced, so those counts are "at most" or "not known" |
| Authority analysis (issuer + SAC admin as G-address) | Working: unit tested, and run live on testnet (outputs in [docs/testnet.md](docs/testnet.md)) |
| ML-DSA-65 signing, shared test vector with the contract | Working: tested in TypeScript and Rust, and verified on chain by the testnet `attest` calls in [docs/testnet.md](docs/testnet.md) |
| Attestation registry contract | Working: 10 tests against the real Soroban host function; deployed on testnet |
| Reading SAC admin from RPC | Working on testnet: a contract admin, a smart-account admin and an undeployed SAC (`none`) all read correctly; unit tested |
| Submitting attestations (`register`, `attest`) and reading them (`check`) | Working on testnet, end to end: tx hashes in [docs/testnet.md](docs/testnet.md) |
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
docs/tracing.md                   how each admin contract is followed to its keys
docs/testnet.md                   contract IDs, transactions and sample output
docs/migration.md                 what the migration plan proposes, and what has been run
```

## Limits, stated plainly

- A key count is about signing keys on chain. It cannot see off-chain key splitting, who holds a key, or whether two keys belong to one person.
- A verdict covers asset authority only. It does not say holders' accounts, validators, bridges or anchors are safe.
- Hash (`sha256_hash`) and pre-authorised transaction signers are treated as not forgeable by Shor's algorithm. secp256r1 (WebAuthn/passkey) and secp256k1 (Ethereum-style) signers are treated as forgeable, like Ed25519.
- Contract admins are traced from published source matched to a wasm hash. That match is not a reproducible build, which is why a contract admin can never make a verdict SAFE.
- The on-chain ML-DSA host function relies on the RustCrypto `ml-dsa` crate, which has not been independently audited. Nothing here is audited.

## License

MIT
