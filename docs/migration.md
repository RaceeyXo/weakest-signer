# Migration plan

For every path that is open or untraced, the scan says what would close it. Role rotations and SAC-admin moves come first, then the issuer account, where it gives two options:

- **Wait for Stage 2** of Stellar's Quantum Preparedness Plan (SDF plans it for Q1 2027), then add a post-quantum signer to the existing issuer. The issuer stays usable.
- **Lock the issuer for good**, only if it must never act again. All signers are removed in one transaction. Removing them one at a time strands a multisig issuer half way: on a 2-of-4 testnet account the fourth removal failed with `tx_bad_auth`, because the one key left could no longer meet the threshold.

For testnet USDC it also lists Circle's own two-step calls (`transfer_admin` / `accept_admin`, `transfer_ownership` / `accept_ownership`, `update_minter_asset_controller`, `update_blocklister`). For an OpenZeppelin smart account it names the rule and the `add_signer` / `remove_signer` calls. It is a checklist to review, not a script: none of it has been run against a real asset.
