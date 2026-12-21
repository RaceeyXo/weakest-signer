# Weakest Signer scan: testnet

Scanned 2026-12-21 from `../../assets/testnet.txt` (path relative to this folder). One JSON report per asset in this folder.

| Asset | Label | Verdict | SAC admin | Forgeable | Unknown | Ledger |
|---|---|---|---|---|---|---|
| `USDC:GBBD…FLA5` | Circle testnet USDC | **EXPOSED** | Circle FiatTokenAdmin CCEL…UWSB | take_over_issuer, mint, freeze, change_sac_admin | — | 6368808 |
| `EURC:GB3Q…ZTVO` | most-held testnet EURC | **EXPOSED** | Circle FiatTokenAdmin CAFI…NLYW | take_over_issuer, mint, change_sac_admin | — | 6368808 |
| `PYUSD:GBT2…UU7G` | most-held testnet PYUSD | **EXPOSED** | untraced contract CBZ5…TVD3 | take_over_issuer, mint, freeze, clawback | change_sac_admin | 6368808 |
| `TMGUSD:GB7Z…CPGY` | M0 MGUSD gateway asset | **EXPOSED** | M0 MGUSD Minter Gateway CCPG…YJME | take_over_issuer, mint, freeze, clawback, change_sac_admin | — | 6368808 |
| `TMGUSD:GDXJ…W6C3` | most-held testnet TMGUSD | **EXPOSED** | untraced contract CD6D…B3I3 | take_over_issuer, mint, freeze, clawback | change_sac_admin | 6368808 |
| `SRT:GCDN…JY6B` | SDF reference token | **EXPOSED** | issuer | take_over_issuer, mint, change_sac_admin | — | 6368808 |
| `AQUA:GAHP…AGER` | most-held testnet AQUA | **EXPOSED** | issuer | take_over_issuer, mint, freeze, clawback, change_sac_admin | — | 6368808 |
| `USDT:GAHP…AGER` | most-held testnet USDT | **EXPOSED** | issuer | take_over_issuer, mint, freeze, clawback, change_sac_admin | — | 6368808 |
| `BTC:GAHP…AGER` | most-held testnet BTC | **EXPOSED** | issuer | take_over_issuer, mint, freeze, clawback, change_sac_admin | — | 6368808 |
| `yUSDC:GC5P…A6WN` | most-held testnet yUSDC | **EXPOSED** | no SAC deployed | take_over_issuer, mint | — | 6368808 |
| `BENJI:GBNF…7AH5` | most-held testnet BENJI | **EXPOSED** | issuer | take_over_issuer, mint, freeze, clawback, change_sac_admin | — | 6368808 |
| `ARST:GB7T…P2JO` | most-held testnet ARST | **EXPOSED** | no SAC deployed | take_over_issuer, mint | — | 6368808 |
| `NGNC:GCYV…U7VS` | most-held testnet NGNC | **EXPOSED** | no SAC deployed | take_over_issuer, mint | — | 6368808 |
| `WSPQ:GAYD…WSM5` | fixture: ML-DSA smart-account admin | **UNKNOWN** | smart account CBFG…TRDW | — | mint, change_sac_admin | 6368808 |
| `WSED:GB7J…ZG4P` | fixture: Ed25519 smart-account admin | **EXPOSED** | smart account CCOT…XQ6W | mint, change_sac_admin | — | 6368808 |
