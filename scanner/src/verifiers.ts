/**
 * Signature verifier contracts for OpenZeppelin smart-account External
 * signers, pinned by wasm hash. A verifier not listed here is never trusted,
 * whatever it is called: its signers come out UNKNOWN.
 *
 * Add a hash only after reading the source it was built from and confirming
 * the hash on chain. A wrong `ml_dsa` entry could hide a forgeable signer, so
 * those need the most care; the analysis still never reports SAFE through a
 * smart account on its own.
 */
import type { VerifierScheme } from './types.js';

export interface PinnedVerifier {
  scheme: VerifierScheme;
  source: string;
  /** A testnet or mainnet contract seen running this wasm. */
  seenAt: string;
}

export const VERIFIERS: Record<string, PinnedVerifier> = {
  // ML-DSA-65: key_data = sha256(public key); checks it, then ml_dsa_65_verify
  // (traps on failure) with context "nido-mldsa-v1".
  '5c465c219edc6f4820b912dc4e2626ae6c0f55aa937f940d413189463877c3d6': {
    scheme: 'ml_dsa',
    source: 'brunomlr/mldsa-smart-account-demo@fea690b contracts/mldsa-verifier',
    seenAt: 'testnet CDV5DSETQOPMFHGFE2J4CAY3ZCGLJEB2LX33NPJMA3GG3YAW6VWTZQ7G',
  },
  // OpenZeppelin multisig ed25519-verifier example: plain ed25519_verify.
  e52f9ec4ab5ba4960a6a22f9e3506e1f0e08dc8e289fba54ce43c5812e1b5d29: {
    scheme: 'ed25519',
    source: 'OpenZeppelin/stellar-contracts examples/multisig-smart-account/ed25519-verifier (deployed unmodified by the demo above)',
    seenAt: 'testnet CANEQUGBFFSGB7CC5OBJ5SFWTNDN2S6LDSP3YH6DY4Z55STBDUMMJ4RZ',
  },
};
