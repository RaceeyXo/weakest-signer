# Testnet evidence

Contract IDs, transactions and sample output behind the claims in the [README](../README.md).

## Deployment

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
          --subject c8842fe59e4d9243c2219b4a1f73420f19ebcf9cc5779500e3ea67409bba99ec --max_age_ledgers 518400
1

$ stellar contract invoke ... -- latest --scanner_id ef0d…80c7 --subject c884…99ec
{"recorded_ledger":6333412,"report_hash":"69c713c723f97f02dcb7a714779af24397f64418d444af0a3185f61fb2242782","scanned_ledger":6333410,"verdict":1}
```

`1` is EXPOSED. The `latest` output is from the first attestation; USDC has since been re-attested twice (`f2cae794…` with the traced report, then `1fba9937…`, see Fresh attestations), and `latest` returns the newest. The subject is `sha256("USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")`. The same call returns `2` (UNKNOWN) for an asset with no attestation, and for this one with `--max_age_ledgers 0`, because the verdict is then too old. 518400 ledgers is about 30 days, the same limit the demo pool uses.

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

## Lending pool run (23 Dec 2026)

Produced by `npm run demo:pool`.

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

## Batch scan of testnet

`npm run cli -- scan-many ../assets/testnet.txt --network testnet --out ../results/testnet` scans 15 assets (last run 23 December 2026). Apart from our two fixtures, the issuers were picked as the most-held issuer of each code on testnet Horizon, so a label like "testnet EURC" says what the asset is called, not who runs it.

- 14 of 15 are **EXPOSED**; the only exception is the WSPQ fixture (**UNKNOWN**, ML-DSA-only admin).
- 5 assets (SRT, AQUA, USDT, BTC, BENJI) still have the issuer itself as SAC admin, so the issuer's Ed25519 signers reach every capability through both the classic and the SAC path.
- 3 assets (yUSDC, ARST, NGNC) have no SAC deployed: only the classic issuer path exists, and its signers are Ed25519.
- 2 assets (testnet PYUSD, the second TMGUSD) use admin contracts with no profile yet (wasm `3f50f7eb148a…` and `dff84c2723ec…`); their SAC-admin findings are UNKNOWN, but the classic issuer path already makes them EXPOSED.

Full table: [`results/testnet/README.md`](../results/testnet/README.md); one JSON report per asset next to it.

## Fresh attestations (21 Dec 2026)

Attested with the 21 December scanner. Reports have since moved to schema v2 (they carry key counts), so a report produced today hashes differently from these. Read back on 24 December at ledger ~6422400, by simulating the registry's `check` with `max_age_ledgers 518400` (about 30 days): it returns the attested verdict for all four. With 17280 (about a day) it returns `2` for all four, because the scans are older than that.

| Asset | Verdict | `attest` tx |
|---|---|---|
| USDC | EXPOSED | [`1fba9937…`](https://stellar.expert/explorer/testnet/tx/1fba9937580111838ada29274d84700f0a30b9608d90ea983ffa19e9eb7c673a) |
| WSPQ | UNKNOWN | [`6e92bbe9…`](https://stellar.expert/explorer/testnet/tx/6e92bbe92115dfb2c6f851a821323718e405a35c1c78883460d99b3cfde0d7dd) |
| WSED | EXPOSED | [`b3a79ad5…`](https://stellar.expert/explorer/testnet/tx/b3a79ad577b531f0e43b2980f5b57bc87399c5844f7b1c17f497dbf53d88cdf1) |
| TMGUSD (`GB7Z…CPGY`) | EXPOSED | [`4d5d4c9a…`](https://stellar.expert/explorer/testnet/tx/4d5d4c9a3e8e2ef6484a4dbbe41f3f94d4cde2464850df930c6a3fb8644df348) |
