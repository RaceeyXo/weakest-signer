/**
 * The core of Weakest Signer: given who controls an asset, decide for each
 * dangerous capability whether an attacker who can forge only
 * quantum-vulnerable signatures (Ed25519 today) could exercise it.
 *
 * Pure functions, no network. Everything here is unit tested.
 */
import type {
  Capability,
  ClassicAccount,
  Finding,
  Holder,
  Forgeable,
  KeyKind,
  Route,
  SacAdmin,
  ThresholdLevel,
  Verdict,
} from './types.js';

/** Would a large quantum computer let an attacker produce this key's signature? */
export function isShorVulnerable(kind: KeyKind): Forgeable {
  switch (kind) {
    case 'ed25519':
      return 'yes';
    case 'sha256_hash':
    case 'preauth_tx':
    case 'ml_dsa':
      return 'no';
    case 'contract':
      return 'unknown';
  }
}

export interface ThresholdAnalysis {
  /** Can the account's real signers still meet this threshold at all? */
  reachable: boolean;
  /** Can the Shor-vulnerable signers alone meet it? */
  forgeable: Forgeable;
  /** Weight needed: Stellar requires at least 1 even when the threshold is 0. */
  needed: number;
  vulnerableWeight: number;
  totalWeight: number;
  vulnerableSigners: string[];
}

export function analyseThreshold(
  account: ClassicAccount,
  level: ThresholdLevel,
): ThresholdAnalysis {
  const needed = Math.max(account.thresholds[level], 1);
  let total = 0;
  let vulnerable = 0;
  let unknown = 0;
  const vulnerableSigners: string[] = [];

  for (const s of account.signers) {
    if (s.weight <= 0) continue;
    total += s.weight;
    const v = isShorVulnerable(s.kind);
    if (v === 'yes') {
      vulnerable += s.weight;
      vulnerableSigners.push(s.key);
    } else if (v === 'unknown') {
      unknown += s.weight;
    }
  }

  let forgeable: Forgeable;
  if (vulnerable >= needed) forgeable = 'yes';
  else if (vulnerable + unknown >= needed) forgeable = 'unknown';
  else forgeable = 'no';

  return {
    reachable: total >= needed,
    forgeable,
    needed,
    vulnerableWeight: vulnerable,
    totalWeight: total,
    vulnerableSigners,
  };
}

function short(key: string): string {
  return key.length > 12 ? `${key.slice(0, 5)}…${key.slice(-4)}` : key;
}

function describe(label: string, account: ClassicAccount, level: ThresholdLevel, a: ThresholdAnalysis): string[] {
  return [
    `${label} ${short(account.id)}`,
    `${level} threshold needs weight ${a.needed}`,
    `quantum-vulnerable weight ${a.vulnerableWeight} of ${a.totalWeight}` +
      (a.vulnerableSigners.length ? ` (${a.vulnerableSigners.map(short).join(', ')})` : ''),
  ];
}

/** One capability exercised through a classic account at a given threshold. */
function classicFinding(
  capability: Finding['capability'],
  label: string,
  account: ClassicAccount,
  level: ThresholdLevel,
): Finding {
  const a = analyseThreshold(account, level);
  const path = describe(label, account, level, a);
  if (!a.reachable) {
    return {
      capability,
      path,
      forgeable: 'no',
      reason: `${label} is locked at the ${level} threshold: no set of signers can reach it`,
    };
  }
  const reason =
    a.forgeable === 'yes'
      ? `Forging the Ed25519 signers alone reaches the ${level} threshold`
      : a.forgeable === 'unknown'
        ? `Reaching the ${level} threshold depends on signers we could not classify`
        : `Ed25519 signers alone cannot reach the ${level} threshold`;
  return { capability, path, forgeable: a.forgeable, reason };
}

/**
 * Stellar operation thresholds used here:
 *  - Payment from the issuer (minting): medium
 *  - SetTrustLineFlags / AllowTrust (freeze): low
 *  - Clawback: medium
 *  - SetOptions changing signers or thresholds: high
 *  - Soroban require_auth for a G-address (SAC admin calls): medium
 */
export function analyseIssuer(issuer: ClassicAccount): Finding[] {
  const findings: Finding[] = [
    classicFinding('take_over_issuer', 'issuer', issuer, 'high'),
    classicFinding('mint', 'issuer', issuer, 'med'),
  ];
  if (issuer.flags.authRevocable) {
    findings.push(classicFinding('freeze', 'issuer', issuer, 'low'));
  }
  if (issuer.flags.authClawbackEnabled) {
    findings.push(classicFinding('clawback', 'issuer', issuer, 'med'));
  }
  return findings;
}

export function analyseSacAdmin(admin: SacAdmin, issuer: ClassicAccount): Finding[] {
  // Capabilities the SAC admin holds. Freeze and clawback through the SAC
  // still depend on the issuer's flags, so only list them when enabled.
  const caps: Finding['capability'][] = ['mint', 'change_sac_admin'];
  if (issuer.flags.authRevocable) caps.push('freeze');
  if (issuer.flags.authClawbackEnabled) caps.push('clawback');

  switch (admin.kind) {
    case 'none':
      return [];
    case 'account': {
      const account = admin.id === issuer.id ? issuer : admin.account;
      if (!account) {
        return caps.map((capability) => ({
          capability,
          path: [`SAC admin ${short(admin.id)}`],
          forgeable: 'unknown' as const,
          reason: 'SAC admin is a G-address we could not load',
        }));
      }
      const label = admin.id === issuer.id ? 'SAC admin = issuer' : 'SAC admin account';
      return caps.map((c) => classicFinding(c, label, account, 'med'));
    }
    case 'contract':
      return caps.map((capability) => ({
        capability,
        path: [`SAC admin contract ${short(admin.id)}`],
        forgeable: 'unknown' as const,
        reason: admin.reason ?? 'SAC admin is a contract; its authorisation rules are not traced yet',
      }));
    case 'managed':
      return caps.map((capability) => managedFinding(admin, capability));
    case 'unreadable':
      return caps.map((capability) => ({
        capability,
        path: ['SAC admin'],
        forgeable: 'unknown' as const,
        reason: `Could not read the SAC admin: ${admin.reason}`,
      }));
  }
}

function holderFinding(capability: Capability, holder: Holder): Finding {
  if (holder.kind === 'contract') {
    return {
      capability,
      path: [`held by contract ${short(holder.id)}`],
      forgeable: 'unknown',
      reason: 'a role is held by a contract whose rules are not traced',
    };
  }
  if (!holder.account) {
    return {
      capability,
      path: [`held by ${short(holder.id)}`],
      forgeable: 'unknown',
      reason: 'a role is held by a G-address we could not load',
    };
  }
  // Soroban require_auth on a G-address checks the medium threshold.
  return classicFinding(capability, 'held by', holder.account, 'med');
}

/**
 * One route through an admin contract. Every holder must authorise, so the
 * route is closed if any holder is safe, open only if all are forgeable.
 */
export function routeFinding(route: Route): Finding {
  const { capability, via, holders } = route;
  const per = holders.map((h) => holderFinding(capability, h));
  const path = [via, ...per.flatMap((f) => f.path)];
  if (per.length === 0) {
    return { capability, path, forgeable: 'unknown', reason: 'route with no holders' };
  }
  const closed = per.find((f) => f.forgeable === 'no');
  if (closed) return { capability, path, forgeable: 'no', reason: closed.reason };
  const open = per.find((f) => f.forgeable === 'unknown');
  if (open) return { capability, path, forgeable: 'unknown', reason: open.reason };
  return {
    capability,
    path,
    forgeable: 'yes',
    reason: per.length === 1 ? per[0]!.reason : `Forging Ed25519 signers alone satisfies all ${per.length} required roles`,
  };
}

/**
 * A capability reached through a profiled admin contract. Any forgeable route
 * is enough. A capability with every route closed is still UNKNOWN: the role
 * map comes from published source, not from a build we verified against the
 * deployed wasm, so it must not produce SAFE by itself.
 */
function managedFinding(admin: Extract<SacAdmin, { kind: 'managed' }>, capability: Capability): Finding {
  const head = `SAC admin ${admin.profile} ${short(admin.id)}`;
  const per = admin.routes.filter((r) => r.capability === capability).map(routeFinding);
  const yes = per.filter((f) => f.forgeable === 'yes');
  const worst = yes[0] ?? per.find((f) => f.forgeable === 'unknown');
  if (worst) {
    const count = worst.forgeable === 'yes' ? `${yes.length} of ${per.length}` : `1 of ${per.length}`;
    return {
      capability,
      path: [head, ...worst.path],
      forgeable: worst.forgeable,
      reason: `${worst.reason} (${count} routes ${worst.forgeable === 'yes' ? 'forgeable' : 'unresolved'})`,
    };
  }
  return {
    capability,
    path: [head, `${per.length} routes, all closed`],
    forgeable: 'unknown',
    reason: `Every route is closed per ${admin.source}, but that role map is not tied to a verified build of the deployed wasm`,
  };
}

/** EXPOSED beats UNKNOWN beats SAFE. Never report SAFE over an unknown. */
export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((f) => f.forgeable === 'yes')) return 'EXPOSED';
  if (findings.some((f) => f.forgeable === 'unknown')) return 'UNKNOWN';
  return 'SAFE';
}

export function analyseAsset(issuer: ClassicAccount, sacAdmin: SacAdmin): { verdict: Verdict; findings: Finding[] } {
  const findings = [...analyseIssuer(issuer), ...analyseSacAdmin(sacAdmin, issuer)];
  return { verdict: verdictOf(findings), findings };
}
