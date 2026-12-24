/** Kinds of key that can authorise something on Stellar. */
export type KeyKind =
  | 'ed25519' // classic account key or G-address: broken by Shor
  | 'secp256k1' // Ethereum-style key: broken by Shor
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

/** Signature schemes a pinned verifier contract checks. */
export type VerifierScheme = 'ed25519' | 'secp256r1' | 'ml_dsa';

/** A signer in an OpenZeppelin smart-account context rule. */
export type AccountSigner =
  /** Signer::Delegated(address): that address's own auth. */
  | { kind: 'delegated'; holder: Holder }
  /**
   * Signer::External(verifier, key). `scheme` is set only when the verifier's
   * wasm hash is pinned; an unpinned verifier is never trusted by name.
   * `key` identifies the public key, so the same key is counted once.
   */
  | { kind: 'external'; verifier: string; wasmHash?: string; scheme?: VerifierScheme; key?: string };

/** Which calls a context rule may authorise. */
export type RuleContext =
  | { kind: 'default' }
  | { kind: 'call'; contract: string }
  /** CreateContract / CreateContractExternalRef: cannot authorise a call. */
  | { kind: 'create' };

export interface ContextRule {
  id: number;
  name: string;
  context: RuleContext;
  /** Last ledger the rule is valid for; absent means no expiry. */
  validUntil?: number;
  signers: AccountSigner[];
  /** Policy contracts; with any policy the rule's checks are not traced. */
  policies: string[];
}

/** An OpenZeppelin stellar-accounts (v0.8 layout) smart account, as read. */
export interface SmartAccount {
  id: string;
  wasmHash: string;
  /** Ledger the rules were read at, for expiry. */
  asOfLedger: number;
  rules: ContextRule[];
}

/** Who holds a role inside an admin contract. */
export type Holder =
  | { kind: 'account'; id: string; account?: ClassicAccount }
  | { kind: 'contract'; id: string; reason?: string }
  | { kind: 'smart_account'; id: string; smart: SmartAccount }
  | MultisigHolder
  | ControlledHolder;

/** A contract that authorises calls once `threshold` of its signers have signed. */
export interface MultisigHolder {
  kind: 'multisig';
  id: string;
  profile: string;
  source: string;
  threshold: number;
  signers: { key: string; kind: KeyKind }[];
  /** Why there may be other ways in. Set when the contract's own source could not be read. */
  untraced?: string;
}

/** A contract that others control, for example a bridge whose owner can replace its code. */
export interface ControlledHolder {
  kind: 'controlled';
  id: string;
  profile: string;
  source: string;
  /** Any one way is enough; within a way, every holder must authorise. */
  ways: { via: string; holders: Holder[] }[];
  /** A further way in that is not traced. */
  untraced?: string;
}

/**
 * One way to reach a SAC capability through an admin contract. Every holder
 * listed must authorise (for example the pauser to unpause, then the minter
 * controller to configure a minter), so the route is forgeable only if all
 * of them are.
 */
export interface Route {
  capability: Capability;
  /** How, e.g. 'role "admin" → upgrade (replaces the contract code)'. */
  via: string;
  holders: Holder[];
  /** The contract call that moves this route's role to another holder, from the profile's source. */
  rotate?: string;
}

/**
 * Who controls the Stellar Asset Contract admin role.
 * - `none`: no SAC is deployed, so only the classic issuer path exists.
 * - `account`: a G-address, evaluated like any classic account.
 * - `contract`: a C-address we could not trace; every capability is unknown.
 * - `managed`: a contract whose wasm hash matches a known profile, traced to
 *   the role holders behind each capability. `source` says where the role
 *   map came from; it is published source, not a verified build, so a
 *   managed admin never lets the verdict come out SAFE on its own.
 * - `smart_account`: an OpenZeppelin smart account, judged by its context
 *   rules; like `managed`, never SAFE on its own (code not build-verified).
 * - `unreadable`: we could not read it; the verdict must not say SAFE.
 */
export type SacAdmin =
  | { kind: 'none' }
  | { kind: 'account'; id: string; account?: ClassicAccount }
  | { kind: 'contract'; id: string; reason?: string }
  | { kind: 'managed'; id: string; profile: string; source: string; routes: Route[] }
  | { kind: 'smart_account'; id: string; smart: SmartAccount }
  | { kind: 'unreadable'; reason: string };

export type Forgeable = 'yes' | 'no' | 'unknown';

export interface Finding {
  capability: Capability;
  /** Human-readable chain of authority, e.g. ["issuer GABC…", "medium threshold 1", "ed25519 GABC… weight 1"] */
  path: string[];
  forgeable: Forgeable;
  reason: string;
  /** What would close this path. Set only when it is not already closed. */
  remedy?: Remedy;
}

/**
 * A structured fix for one finding; src/migrate.ts turns it into exact steps.
 * Keys are full addresses, never shortened.
 */
export type Remedy =
  /** Remove every signer from a classic issuer so nothing can sign for it. */
  | { kind: 'lock_issuer'; issuer: string; signers: string[] }
  /** Point the SAC at a post-quantum admin with `set_admin`, signed by the current admin. */
  | { kind: 'move_sac_admin'; sacId: string; from: string; isIssuer: boolean }
  /** Move each open role in a profiled admin contract, using the contract's own functions. */
  | { kind: 'rotate_roles'; contract: string; profile: string; routes: { via: string; step: string }[] }
  /** Replace the quantum-vulnerable signers of one smart-account context rule. */
  | { kind: 'replace_rule_signers'; account: string; rule: number; ruleName: string }
  /** The scanner does not evaluate this rule's policies. */
  | { kind: 'review_policies'; account: string; rule: number; policies: string[] }
  /** An admin or role holder contract the scanner cannot trace. */
  | { kind: 'trace_contract'; contract: string; reason: string }
  /** Every key is post-quantum; only a verified build of the code is missing. */
  | { kind: 'verify_build'; contract: string; wasmHash?: string }
  /** The authority could not be read; scan again. */
  | { kind: 'rescan'; reason: string };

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
  schema: 'weakest-signer/report/v2';
  /** `CODE:ISSUER` for an asset. */
  subject: string;
  network: string;
  scannedLedger: number;
  sacContractId: string;
  /** Who holds the SAC admin role, as traced. */
  sacAdmin: SacAdminSummary;
  verdict: Verdict;
  findings: Finding[];
  /** Fewest stolen keys that are enough for each capability. */
  keyCounts: Partial<Record<Capability, KeyCount>>;
}

/**
 * The smallest number of distinct keys whose theft is enough. `min` and `max`
 * differ when part of the authority is untraced. `null` means no set of keys
 * is enough: for `max`, going by what was traced; for `min`, in any case.
 */
export interface KeyCount {
  min: number | null;
  max: number | null;
  /** One set of `max` keys that is enough. */
  keys: string[];
}

export interface SacAdminSummary {
  kind: SacAdmin['kind'];
  id?: string;
  /** Profile name for `managed`, wasm hash for `smart_account`, reason for `contract` / `unreadable`. */
  detail?: string;
}
