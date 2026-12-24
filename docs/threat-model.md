# Threat model

## Two attackers

**A key thief.** Someone who can steal signing keys, whatever their scheme. The key count is the fewest distinct on-chain keys they need for each action. It does not say how hard a key is to steal, whether it is split off chain (MPC), or whether two keys sit with the same person. Untraced authority makes the count a range.

**A quantum attacker**, covered by the rest of this document.

## The quantum attacker

Someone with a cryptographically relevant quantum computer who can recover an Ed25519 private key from its public key (Shor's algorithm). Every Stellar G-address *is* an Ed25519 public key, so every classic key is exposed from the moment it exists.

The attacker cannot forge ML-DSA signatures and cannot invert SHA-256 (Grover's speed-up is not enough at 256 bits).

## The question Weakest Signer answers

> For this asset, which privileged actions could that attacker perform by forging only Ed25519 signatures?

Privileged actions: minting, freezing holders, clawing back balances, taking over the issuer account, and handing the Stellar Asset Contract admin role to themselves.

## Not covered

- Holders' own accounts (that is what quantum-safe wallets address).
- Consensus: validators sign SCP messages with Ed25519.
- Bridges, anchors, oracles and off-chain custody of the issuer's keys.
- Upgradeable contracts that hold assets, unless they are the SAC admin.
- Implementation bugs in the ML-DSA host function or in this code.

## Why the attestation is itself post-quantum

If the verdict were authorised by the relayer's Ed25519 key, the same attacker could write "SAFE" next to a vulnerable asset. Instead the registry checks an ML-DSA-65 signature from a scanner key that consumers choose to trust, binds the network id and the scan ledger into the signed message, and refuses older scans.

## Contract admins

When the SAC admin is a contract, the scanner reads its storage and applies a profile (role-gated admin contracts) or the OpenZeppelin smart-account rules. Both are written from published source and matched to the deployed contract by wasm hash, not by a reproducible build. One exception: the Stellar source of LayerZero's OneSig multisig is not published. Its threshold rule was checked by running the deployed bytecode, and its key count is always "at most". Its signers are stored as addresses, so a quantum attacker needs a signer's public key first, which that signer's first signature reveals; the scanner counts them all as forgeable. A wrong profile could hide a route, so a contract can only make a verdict EXPOSED or UNKNOWN, never SAFE. Storage the profile does not explain, an incomplete read, a policy, or a verifier whose wasm hash is not pinned all report UNKNOWN.

secp256r1 (passkey) signers are counted as forgeable: Shor breaks elliptic-curve keys generally, not only Ed25519.

## Known gap

The scanner's own ML-DSA seed is a file on the operator's machine. Protect it like any signing key; rotate by registering a new key and telling consumers the new scanner id.
