/**
 * The core of Weakest Signer: given who controls an asset, decide for each
 * dangerous capability whether an attacker who can forge only
 * quantum-vulnerable signatures (Ed25519 today) could exercise it.
 *
 * Pure functions, no network. Everything here is unit tested.
 */
import type {
  AccountSigner,
  Capability,
  ContextRule,
  ClassicAccount,
  ControlledHolder,
  Finding,
  Holder,
  Forgeable,
  Remedy,
  KeyKind,
  MultisigHolder,
  Route,
  SacAdmin,
  SmartAccount,
  ThresholdLevel,
  Verdict,
} from './types.js';

/** Would a large quantum computer let an attacker produce this key's signature? */
export function isShorVulnerable(kind: KeyKind): Forgeable {
  switch (kind) {
    case 'ed25519':
    case 'secp256k1':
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

/** Attaches a remedy unless the path is already closed. */
function withRemedy(f: Finding, remedy: Remedy | undefined): Finding {
  return f.forgeable === 'no' || !remedy ? f : { ...f, remedy };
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
  const caps: [Capability, ThresholdLevel][] = [
    ['take_over_issuer', 'high'],
    ['mint', 'med'],
  ];
  if (issuer.flags.authRevocable) caps.push(['freeze', 'low']);
  if (issuer.flags.authClawbackEnabled) caps.push(['clawback', 'med']);
  const lock: Remedy = {
    kind: 'lock_issuer',
    issuer: issuer.id,
    signers: issuer.signers.filter((s) => s.weight > 0).map((s) => s.key),
  };
  return caps.map(([c, level]) => withRemedy(classicFinding(c, 'issuer', issuer, level), lock));
}

export function analyseSacAdmin(admin: SacAdmin, issuer: ClassicAccount, sacId = ''): Finding[] {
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
          remedy: { kind: 'rescan', reason: `could not load ${admin.id}` },
        }));
      }
      const label = admin.id === issuer.id ? 'SAC admin = issuer' : 'SAC admin account';
      const move: Remedy = { kind: 'move_sac_admin', sacId, from: admin.id, isIssuer: admin.id === issuer.id };
      return caps.map((c) => withRemedy(classicFinding(c, label, account, 'med'), move));
    }
    case 'contract':
      return caps.map((capability) => ({
        capability,
        path: [`SAC admin contract ${short(admin.id)}`],
        forgeable: 'unknown' as const,
        reason: admin.reason ?? 'SAC admin is a contract; its authorisation rules are not traced yet',
        remedy: { kind: 'trace_contract', contract: admin.id, reason: admin.reason ?? 'not traced' },
      }));
    case 'managed':
      return caps.map((capability) => managedFinding(admin, capability));
    case 'smart_account':
      // The SAC calls require_auth on its admin: the auth context is a call
      // to the SAC itself.
      return caps.map((capability) => smartAccountFinding(capability, admin.smart, sacId));
    case 'unreadable':
      return caps.map((capability) => ({
        capability,
        path: ['SAC admin'],
        forgeable: 'unknown' as const,
        reason: `Could not read the SAC admin: ${admin.reason}`,
        remedy: { kind: 'rescan', reason: admin.reason },
      }));
  }
}

function holderFinding(capability: Capability, holder: Holder, target: string, depth = 0): Finding {
  if (holder.kind === 'contract') {
    return {
      capability,
      path: [`held by contract ${short(holder.id)}`],
      forgeable: 'unknown',
      reason: holder.reason ?? 'a role is held by a contract whose rules are not traced',
      remedy: { kind: 'trace_contract', contract: holder.id, reason: holder.reason ?? 'not traced' },
    };
  }
  if (holder.kind === 'smart_account') {
    if (depth > 2) {
      return { capability, path: [`smart account ${short(holder.id)}`], forgeable: 'unknown', reason: 'smart accounts nested too deep to trace' };
    }
    return smartAccountFinding(capability, holder.smart, target, depth + 1);
  }
  if (holder.kind === 'multisig') return multisigFinding(capability, holder);
  if (holder.kind === 'controlled') return controlledFinding(capability, holder, depth);
  if (!holder.account) {
    return {
      capability,
      path: [`held by ${short(holder.id)}`],
      forgeable: 'unknown',
      reason: 'a role is held by a G-address we could not load',
      remedy: { kind: 'rescan', reason: `could not load ${holder.id}` },
    };
  }
  // Soroban require_auth on a G-address checks the medium threshold.
  return classicFinding(capability, 'held by', holder.account, 'med');
}

/**
 * A multisig contract. Never "no": its rules are not from a verified build,
 * so signers Shor cannot forge leave it unknown.
 */
function multisigFinding(capability: Capability, m: MultisigHolder): Finding {
  const weak = m.signers.filter((s) => isShorVulnerable(s.kind) === 'yes');
  const path = [
    `held by ${m.profile} ${short(m.id)}`,
    `${m.threshold} of ${m.signers.length} signers needed`,
    `quantum-vulnerable signers: ${weak.length}${weak.length ? ` (${weak.map((s) => short(s.key)).join(', ')})` : ''}`,
  ];
  if (weak.length >= m.threshold) {
    const kinds = [...new Set(weak.map((s) => s.kind))].join(' and ');
    return { capability, path, forgeable: 'yes', reason: `Forging ${m.threshold} ${kinds} signers of ${m.profile} is enough` };
  }
  const reason = m.untraced ?? `${m.profile} is recognised by wasm hash, not a verified build`;
  return { capability, path, forgeable: 'unknown', reason, remedy: { kind: 'trace_contract', contract: m.id, reason } };
}

/** A contract others control: any one way in is enough, and like every contract it is never "no" by itself. */
function controlledFinding(capability: Capability, c: ControlledHolder, depth: number): Finding {
  const head = `held by ${c.profile} ${short(c.id)}`;
  const unknown = (reason: string, path: string[] = [], remedy?: Remedy): Finding => ({
    capability,
    path: [head, ...path],
    forgeable: 'unknown',
    reason,
    remedy: remedy ?? { kind: 'trace_contract', contract: c.id, reason },
  });
  if (depth > 2) return unknown('contracts nested too deep to trace');
  const per = c.ways.map((w) => routeFinding({ capability, via: w.via, holders: w.holders }, c.id, depth + 1));
  const yes = per.find((f) => f.forgeable === 'yes');
  if (yes) return { capability, path: [head, ...yes.path], forgeable: 'yes', reason: yes.reason };
  const open = per.find((f) => f.forgeable === 'unknown');
  if (open) return unknown(open.reason, open.path, open.remedy);
  return unknown(c.untraced ?? `${c.profile} is recognised by wasm hash, not a verified build`);
}

/**
 * One route through an admin contract. Every holder must authorise, so the
 * route is closed if any holder is safe, open only if all are forgeable.
 */
export function routeFinding(route: Route, target = '', depth = 0): Finding {
  const { capability, via, holders } = route;
  const per = holders.map((h) => holderFinding(capability, h, target, depth));
  const path = [via, ...per.flatMap((f) => f.path)];
  if (per.length === 0) {
    return { capability, path, forgeable: 'unknown', reason: 'route with no holders' };
  }
  const closed = per.find((f) => f.forgeable === 'no');
  if (closed) return { capability, path, forgeable: 'no', reason: closed.reason };
  const open = per.find((f) => f.forgeable === 'unknown');
  if (open) return withRemedy({ capability, path, forgeable: 'unknown', reason: open.reason }, open.remedy);
  return {
    capability,
    path,
    forgeable: 'yes',
    reason: per.length === 1 ? per[0]!.reason : `Forging quantum-vulnerable signers alone satisfies all ${per.length} required roles`,
    ...(per.length === 1 && per[0]!.remedy ? { remedy: per[0]!.remedy } : {}),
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
  const routes = admin.routes.filter((r) => r.capability === capability);
  const per = routes.map((r) => routeFinding(r, admin.id));
  const yes = per.filter((f) => f.forgeable === 'yes');
  const worst = yes[0] ?? per.find((f) => f.forgeable === 'unknown');
  if (worst) {
    const count = worst.forgeable === 'yes' ? `${yes.length} of ${per.length}` : `1 of ${per.length}`;
    // A holder's own remedy (a smart-account rule, an untraced contract) is
    // more specific; otherwise move every open role with the contract's calls.
    const open = routes.filter((_, i) => per[i]!.forgeable === worst.forgeable);
    const steps = open.flatMap((r) => (r.rotate ? [{ via: r.via, step: r.rotate }] : []));
    const remedy: Remedy | undefined =
      worst.remedy ?? (steps.length > 0 ? { kind: 'rotate_roles', contract: admin.id, profile: admin.profile, routes: steps } : undefined);
    return withRemedy(
      {
        capability,
        path: [head, ...worst.path],
        forgeable: worst.forgeable,
        reason: `${worst.reason} (${count} routes ${worst.forgeable === 'yes' ? 'forgeable' : 'unresolved'})`,
      },
      remedy,
    );
  }
  return {
    capability,
    path: [head, `${per.length} routes, all closed`],
    forgeable: 'unknown',
    reason: `Every route is closed per ${admin.source}, but that role map is not tied to a verified build of the deployed wasm`,
    remedy: { kind: 'verify_build', contract: admin.id },
  };
}

/** Is a signer's signature forgeable by someone who can break Ed25519 and ECDSA? */
function signerFinding(capability: Capability, signer: AccountSigner, target: string, depth: number): Finding {
  if (signer.kind === 'delegated') return holderFinding(capability, signer.holder, target, depth);
  const at = `verifier ${short(signer.verifier)}`;
  switch (signer.scheme) {
    case 'ed25519':
    case 'secp256r1':
      return { capability, path: [`${signer.scheme} key via ${at}`], forgeable: 'yes', reason: `a ${signer.scheme} signer: forgeable with Shor` };
    case 'ml_dsa':
      return { capability, path: [`ML-DSA key via ${at}`], forgeable: 'no', reason: 'an ML-DSA signer' };
    case undefined:
      return {
        capability,
        path: [`key via ${at}${signer.wasmHash ? ` (wasm ${signer.wasmHash.slice(0, 12)}…)` : ''}`],
        forgeable: 'unknown',
        reason: 'a signer checked by a verifier whose wasm hash is not pinned',
      };
  }
}

/** Can a context rule authorise a call to `target`? An empty target means unknown: every call rule counts. */
export function ruleApplies(rule: ContextRule, smart: SmartAccount, target: string): boolean {
  if (rule.validUntil !== undefined && rule.validUntil < smart.asOfLedger) return false;
  switch (rule.context.kind) {
    case 'default':
      return true;
    case 'create':
      return false;
    case 'call':
      // A rule for calls to the account itself can add a Default rule or
      // upgrade the account, so it reaches everything.
      return rule.context.contract === smart.id || target === '' || rule.context.contract === target;
  }
}

/** One context rule. Without policies every signer must sign (OZ do_check_auth). */
export function ruleFinding(capability: Capability, rule: ContextRule, target: string, depth = 0, account = ''): Finding {
  const label = `rule ${rule.id} "${rule.name}"`;
  if (rule.policies.length > 0) {
    return {
      capability,
      path: [label, `${rule.policies.length} policies: ${rule.policies.map(short).join(', ')}`],
      forgeable: 'unknown',
      reason: 'a context rule with policies, which are not traced',
      remedy: { kind: 'review_policies', account, rule: rule.id, policies: rule.policies },
    };
  }
  const replace: Remedy = { kind: 'replace_rule_signers', account, rule: rule.id, ruleName: rule.name };
  if (rule.signers.length === 0) {
    return { capability, path: [label, 'no signers, no policies'], forgeable: 'yes', reason: 'a context rule that needs no signature', remedy: replace };
  }
  const per = rule.signers.map((sg) => signerFinding(capability, sg, target, depth));
  const path = [label, ...per.flatMap((f) => f.path)];
  const closed = per.find((f) => f.forgeable === 'no');
  if (closed) return { capability, path, forgeable: 'no', reason: `${label} also needs ${closed.reason}` };
  const open = per.find((f) => f.forgeable === 'unknown');
  // An unpinned verifier's signer is replaced like a forgeable one; a nested
  // untraced holder keeps its own remedy.
  if (open) return { capability, path, forgeable: 'unknown', reason: `${label} depends on ${open.reason}`, remedy: open.remedy ?? replace };
  return { capability, path, forgeable: 'yes', reason: `every signer of ${label} is quantum-vulnerable`, remedy: replace };
}

/**
 * A smart account authorising a call to `target`: the caller picks any one
 * applicable rule, so one forgeable rule is enough. All rules closed is still
 * UNKNOWN: the account's code is identified by storage layout, not by a
 * verified build, so it must not produce SAFE by itself.
 */
export function smartAccountFinding(capability: Capability, smart: SmartAccount, target: string, depth = 0): Finding {
  const head = `smart account ${short(smart.id)}`;
  const rules = smart.rules.filter((r) => ruleApplies(r, smart, target));
  const per = rules.map((r) => ruleFinding(capability, r, target, depth, smart.id));
  const worst = per.find((f) => f.forgeable === 'yes') ?? per.find((f) => f.forgeable === 'unknown');
  if (worst) {
    const n = per.filter((f) => f.forgeable === worst.forgeable).length;
    return {
      capability,
      path: [head, ...worst.path],
      forgeable: worst.forgeable,
      reason: `Smart account: ${worst.reason} (${n} of ${per.length} applicable rules)`,
      ...(worst.remedy ? { remedy: worst.remedy } : {}),
    };
  }
  return {
    capability,
    path: [head, `${per.length} applicable rules, all closed:`, ...per.flatMap((f) => f.path)],
    forgeable: 'unknown',
    reason: 'Every applicable rule needs a signer Shor cannot forge, but the account code (wasm ' +
      `${smart.wasmHash.slice(0, 12)}…) is recognised by storage layout, not a verified build`,
    remedy: { kind: 'verify_build', contract: smart.id, wasmHash: smart.wasmHash },
  };
}

/** EXPOSED beats UNKNOWN beats SAFE. Never report SAFE over an unknown. */
export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((f) => f.forgeable === 'yes')) return 'EXPOSED';
  if (findings.some((f) => f.forgeable === 'unknown')) return 'UNKNOWN';
  return 'SAFE';
}

export function analyseAsset(
  issuer: ClassicAccount,
  sacAdmin: SacAdmin,
  sacId = '',
): { verdict: Verdict; findings: Finding[] } {
  const findings = [...analyseIssuer(issuer), ...analyseSacAdmin(sacAdmin, issuer, sacId)];
  return { verdict: verdictOf(findings), findings };
}
