/** Kinds of key that can authorise something on Stellar. */
export type KeyKind =
  | 'ed25519' // classic account key or G-address: broken by Shor
  | 'sha256_hash' // hash(x) signer: only Grover applies, not considered forgeable
  | 'preauth_tx' // pre-authorised transaction hash: not a signature
  | 'ml_dsa' // FIPS 204 post-quantum key
  | 'contract'; // a C-address whose rules we have not traced

export interface Signer {
  key: string;
  kind: KeyKind;
  weight: number;
}

export interface Thresholds {
  low: number;
  med: number;
  high: number;
}

export interface AccountFlags {
  authRequired: boolean;
  authRevocable: boolean;
  authImmutable: boolean;
  authClawbackEnabled: boolean;
}

/** A classic (G...) account as read from Horizon. */
export interface ClassicAccount {
  id: string;
  signers: Signer[];
  thresholds: Thresholds;
  flags: AccountFlags;
}

export type ThresholdLevel = keyof Thresholds;

/** What an attacker could do with the asset if they control the authority. */
export type Capability =
  | 'mint'
  | 'freeze'
  | 'clawback'
  | 'take_over_issuer'
  | 'change_sac_admin';

/**
 * Who controls the Stellar Asset Contract admin role.
 * - `none`: no SAC is deployed, so only the classic issuer path exists.
 * - `account`: a G-address, evaluated like any classic account.
 * - `contract`: a C-address; its auth rules must be traced (TODO).
 * - `unreadable`: we could not read it; the verdict must not say SAFE.
 */
export type SacAdmin =
  | { kind: 'none' }
  | { kind: 'account'; id: string; account?: ClassicAccount }
  | { kind: 'contract'; id: string }
  | { kind: 'unreadable'; reason: string };

export type Forgeable = 'yes' | 'no' | 'unknown';

export interface Finding {
  capability: Capability;
  /** Human-readable chain of authority, e.g. ["issuer GABC…", "medium threshold 1", "ed25519 GABC… weight 1"] */
  path: string[];
  forgeable: Forgeable;
  reason: string;
}

export type Verdict = 'SAFE' | 'EXPOSED' | 'UNKNOWN';

export const VERDICT_CODE: Record<Verdict, number> = {
  SAFE: 0,
  EXPOSED: 1,
  UNKNOWN: 2,
};

export interface AssetSubject {
  code: string;
  issuer: string;
}

export interface Report {
  schema: 'weakest-signer/report/v1';
  /** `CODE:ISSUER` for an asset. */
  subject: string;
  network: string;
  scannedLedger: number;
  sacContractId: string;
  verdict: Verdict;
  findings: Finding[];
}
