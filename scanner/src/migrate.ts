/**
 * Migration hints: turns each finding's remedy into concrete steps, and a
 * report's remedies into one ordered plan. Pure, so the CLI, the page and
 * the tests share it.
 *
 * The commands are stellar-cli 30 syntax. Role calls are the function names
 * in the admin contract's source that the profile was read from. Nothing here
 * has been run against a real issuer's assets (only the lock transaction, on
 * a throwaway testnet account): treat it as a checklist, not a script.
 */
import { CAPABILITY_ORDER } from './tree.js';
import type { Capability, Remedy, Report } from './types.js';
import { VERIFIERS } from './verifiers.js';

export interface Hint {
  title: string;
  steps: string[];
  /** Irreversible or ordering-sensitive points to read before acting. */
  cautions: string[];
}

export interface PlanItem extends Hint {
  remedy: Remedy;
  capabilities: Capability[];
}

export interface MigrationContext {
  subject: string;
  network: string;
  sacId: string;
  /** Kind of the SAC admin in the report. */
  sacAdminKind: Report['sacAdmin']['kind'];
  sacAdminId?: string;
}

/** The pinned ML-DSA verifier(s) on a network, as text. */
export function mldsaVerifierText(network: string): string {
  const mldsa = Object.entries(VERIFIERS)
    .filter(([, v]) => v.scheme === 'ml_dsa' && v.seenAt.startsWith(network))
    .map(([hash, v]) => `${v.seenAt.split(' ')[1]} (wasm ${hash.slice(0, 12)}…)`);
  return mldsa.length > 0
    ? `the pinned ML-DSA-65 verifier ${mldsa.join(' or ')}`
    : `an ML-DSA verifier pinned in scanner/src/verifiers.ts (none is pinned on ${network} yet)`;
}

/** Where the post-quantum account comes from. */
export function pqAccountNote(network: string): string {
  return (
    'PQ_ACCOUNT is an OpenZeppelin smart account whose every applicable rule needs an External signer ' +
    `checked by ${mldsaVerifierText(network)}, holding your ML-DSA-65 key. The WSPQ testnet fixture in the README is one.`
  );
}

const cli = (network: string, source: string, rest: string) => `stellar ${rest} --source-account ${source} --network ${network}`;

/** What SDF has announced; update when it ships (see AGENTS.md). */
const STAGE_2 =
  "wait for Stage 2 of Stellar's Quantum Preparedness Plan, which SDF plans for Q1 2027 and which lets an existing account add a post-quantum signer.";

/** One transaction that removes every live signer. Signatures are checked before any operation applies. */
export function lockCommand(network: string, issuer: string, signers: string[]): string {
  const ops = signers.filter((s) => s !== issuer).map((s) => `--signer ${s} --signer-weight 0`);
  if (signers.includes(issuer)) ops.push('--master-weight 0');
  const [first = '--master-weight 0', ...rest] = ops;
  if (rest.length === 0) return cli(network, issuer, `tx new set-options ${first}`);
  return [
    // The fee is per transaction and `operation add` does not raise it: 100 stroops per operation.
    cli(network, issuer, `tx new set-options ${first}`) + ` --inclusion-fee ${100 * ops.length} --build-only`,
    ...rest.map((o) => cli(network, issuer, `tx operation add set-options ${o}`)),
    `stellar tx sign --sign-with-key SIGNER --network ${network}`,
    `stellar tx send --network ${network}`,
  ].join(' | ');
}

export function remedyHint(r: Remedy, ctx: MigrationContext): Hint {
  const { network } = ctx;
  switch (r.kind) {
    case 'lock_issuer': {
      const steps: string[] = [];
      const cautions = [
        'Option B is permanent: the issuer can never sign again, so it cannot change its flags, home domain or signers, send classic payments (no more classic minting), or add a post-quantum signer later.',
        'Before option B, set any flags you still need (AUTH_REVOCABLE for freeze, AUTH_CLAWBACK_ENABLED for clawback) and move the SAC admin away from the issuer: once locked, the issuer cannot sign set_admin.',
      ];
      steps.push(
        `Option A, keeps the issuer usable: ${STAGE_2} Then add an ML-DSA signer to ${r.issuer}, set its weight and the thresholds so nothing passes without it, and only then remove the Ed25519 signers. Nothing to sign today.`,
      );
      if (ctx.sacAdminKind === 'none') {
        steps.push(`Option B, first: deploy the SAC so minting keeps working after the lock: ${cli(network, r.issuer, `contract asset deploy --asset ${ctx.subject}`)}`);
        steps.push(`Option B, next: make a post-quantum account the SAC admin: ${cli(network, r.issuer, `contract invoke --id ${ctx.sacId}`)} -- set_admin --new_admin PQ_ACCOUNT`);
      }
      steps.push(`Option B, only if the issuer must never act again: remove every signer in ONE transaction: ${lockCommand(network, r.issuer, r.signers)}`);
      if (r.signers.some((k) => k !== r.issuer)) {
        cautions.push(
          'Do not remove the signers one transaction at a time: once the remaining weight is below the threshold, the rest can no longer be signed for. Collect every signature the high threshold needs (repeat `stellar tx sign`) on the one transaction.',
        );
      }
      steps.push('Scan again: after option B, take_over_issuer and every classic path should read "locked".');
      return { title: "Close the issuer account's Ed25519 path (wait for Stage 2, or lock it for good)", steps, cautions };
    }
    case 'move_sac_admin':
      return {
        title: r.isIssuer ? 'Move the SAC admin off the issuer' : 'Move the SAC admin to a post-quantum account',
        steps: [
          `Deploy PQ_ACCOUNT. ${pqAccountNote(network)}`,
          `${r.isIssuer ? 'The issuer' : `The current admin ${r.from}`} signs: ${cli(network, r.from, `contract invoke --id ${r.sacId}`)} -- set_admin --new_admin PQ_ACCOUNT`,
          'Scan again: the SAC admin should be traced as a smart account with only ML-DSA signers.',
        ],
        cautions: [
          'set_admin takes effect at once with no acceptance step: test that PQ_ACCOUNT can authorise a harmless call (for example on a testnet copy) before pointing the SAC at it.',
          ...(r.isIssuer ? ['This only closes the SAC path. The issuer key still controls the classic path until the issuer is locked.'] : []),
        ],
      };
    case 'rotate_roles':
      return {
        title: `Move the open roles in ${r.profile} ${r.contract} to post-quantum holders`,
        steps: [
          `Deploy PQ_ACCOUNT (one per role, or one shared). ${pqAccountNote(network)}`,
          ...unique(r.routes.map((x) => `${x.step} (closes: ${x.via})`)),
          'Scan again: each route should read as held by a smart account with only ML-DSA signers.',
        ],
        cautions: [
          'Function names come from the source the profile was read from; check them against the deployed contract before signing.',
          'Even with every role post-quantum, a profiled admin contract stays UNKNOWN (not SAFE) until its wasm is verified as a reproducible build.',
        ],
      };
    case 'replace_rule_signers':
      return {
        title: `Replace the quantum-vulnerable signers of rule ${r.rule} "${r.ruleName}" in smart account ${r.account}`,
        steps: [
          `Add an ML-DSA External signer to the rule: call add_signer(${r.rule}, External(VERIFIER, key_data)) on ${r.account}, where VERIFIER is ${mldsaVerifierText(network)} and key_data is what it expects for your ML-DSA-65 public key.`,
          `Then remove each Ed25519, secp256r1, unpinned or Delegated-to-Ed25519 signer: call remove_signer(${r.rule}, signer_id) on ${r.account}.`,
          'Remove or expire any other rule that can still authorise the same calls with a vulnerable signer.',
          'Scan again: every applicable rule should need an ML-DSA signer.',
        ],
        cautions: [
          'Both calls need authorisation from a rule that covers calls to the account itself; add the new signer before removing the old ones so you never lock yourself out.',
          'A rule without policies needs every one of its signers, so adding the ML-DSA signer already closes it; removing the old signers afterwards is tidier, not required.',
        ],
      };
    case 'review_policies':
      return {
        title: `Review the policies on rule ${r.rule} of smart account ${r.account}`,
        steps: [
          `The scanner does not evaluate policy contracts (${r.policies.join(', ')}). Check by hand which signer sets they accept.`,
          'Or use a rule without policies whose signers are all ML-DSA, which the scanner can trace.',
        ],
        cautions: [],
      };
    case 'trace_contract':
      return {
        title: `Make contract ${r.contract} traceable`,
        steps: [
          `The scanner cannot see who controls it (${r.reason}).`,
          'Either publish its source so a profile can be added to scanner/src/profiles.ts, keyed by its wasm hash,',
          'or hand its powers to a recognised post-quantum smart account instead.',
        ],
        cautions: ['Until then every path through it reads UNKNOWN.'],
      };
    case 'verify_build':
      return {
        title: `Nothing to rotate in ${r.contract}: publish a reproducible build`,
        steps: [
          `Every key on this path is post-quantum already. What is missing is proof that the deployed code${r.wasmHash ? ` (wasm ${r.wasmHash})` : ''} is the published source: publish a reproducible build so anyone can rebuild it and compare hashes.`,
        ],
        cautions: ['The scanner never reports SAFE through a contract until it can verify such a build itself.'],
      };
    case 'rescan':
      return { title: 'Scan again', steps: [`Part of the authority could not be read (${r.reason}). Retry; if it persists, check the address on an explorer.`], cautions: [] };
  }
}

function unique<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}

/** Order: SAC and roles before the irreversible issuer lock; information-only items last. */
const ORDER: Record<Remedy['kind'], number> = {
  move_sac_admin: 0,
  rotate_roles: 1,
  replace_rule_signers: 2,
  review_policies: 3,
  trace_contract: 4,
  lock_issuer: 5,
  verify_build: 6,
  rescan: 7,
};

function remedyKey(r: Remedy): string {
  // rotate_roles differs per capability (different routes); merge by contract.
  return r.kind === 'rotate_roles' ? `rotate_roles:${r.contract}` : JSON.stringify(r);
}

/** One item per distinct remedy, with every capability it closes. */
export function migrationPlan(report: Report): PlanItem[] {
  const ctx: MigrationContext = {
    subject: report.subject,
    network: report.network,
    sacId: report.sacContractId,
    sacAdminKind: report.sacAdmin.kind,
    ...(report.sacAdmin.id ? { sacAdminId: report.sacAdmin.id } : {}),
  };
  const byKey = new Map<string, { remedy: Remedy; caps: Set<Capability> }>();
  for (const f of report.findings) {
    if (!f.remedy || f.forgeable === 'no') continue;
    const key = remedyKey(f.remedy);
    const seen = byKey.get(key);
    if (!seen) {
      byKey.set(key, { remedy: f.remedy, caps: new Set([f.capability]) });
      continue;
    }
    seen.caps.add(f.capability);
    if (seen.remedy.kind === 'rotate_roles' && f.remedy.kind === 'rotate_roles') {
      const routes = [...seen.remedy.routes, ...f.remedy.routes];
      seen.remedy = { ...seen.remedy, routes: routes.filter((r, i) => routes.findIndex((x) => x.step === r.step) === i) };
    }
  }
  return [...byKey.values()]
    .sort((a, b) => ORDER[a.remedy.kind] - ORDER[b.remedy.kind])
    .map(({ remedy, caps }) => ({
      remedy,
      capabilities: CAPABILITY_ORDER.filter((c) => caps.has(c)),
      ...remedyHint(remedy, ctx),
    }));
}

/** Plain-text plan for the CLI. */
export function renderPlan(plan: PlanItem[]): string {
  if (plan.length === 0) return 'Nothing to migrate: no open or untraced path.';
  return plan
    .map((p, i) =>
      [
        `${i + 1}. ${p.title}  [closes: ${p.capabilities.join(', ')}]`,
        ...p.steps.map((s) => `   - ${s}`),
        ...p.cautions.map((c) => `   ! ${c}`),
      ].join('\n'),
    )
    .join('\n\n');
}
