import { describe, expect, it } from 'vitest';
import { lockCommand, migrationPlan, remedyHint, renderPlan } from '../src/migrate.js';
import type { Finding, Report } from '../src/types.js';

const ISSUER = 'GB7JCUO3KNGSHSN6S3IAIHU44XNPXXGYQWQ7SLD7HSE35IUXR4ZSZG4P';
const SAC = 'CC2FP3CMXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX';

const report = (findings: Finding[], sacAdmin: Report['sacAdmin'] = { kind: 'account', id: ISSUER }): Report => ({
  schema: 'weakest-signer/report/v2',
  subject: `TEST:${ISSUER}`,
  network: 'testnet',
  scannedLedger: 1,
  sacContractId: SAC,
  sacAdmin,
  verdict: 'EXPOSED',
  findings,
  keyCounts: {},
});
const f = (capability: Finding['capability'], remedy: Finding['remedy'], forgeable: Finding['forgeable'] = 'yes'): Finding => ({
  capability,
  path: [],
  forgeable,
  reason: '',
  ...(remedy ? { remedy } : {}),
});
const lock = { kind: 'lock_issuer' as const, issuer: ISSUER, signers: [ISSUER, 'GSECOND'] };
const move = { kind: 'move_sac_admin' as const, sacId: SAC, from: ISSUER, isIssuer: true };

describe('migrationPlan', () => {
  it('merges identical remedies, moves the SAC admin before the irreversible lock, skips closed paths', () => {
    const plan = migrationPlan(
      report([f('take_over_issuer', lock), f('mint', lock), f('mint', move), f('change_sac_admin', move), f('freeze', lock, 'no')]),
    );
    expect(plan.map((p) => [p.remedy.kind, p.capabilities])).toEqual([
      ['move_sac_admin', ['mint', 'change_sac_admin']],
      ['lock_issuer', ['take_over_issuer', 'mint']],
    ]);
  });

  it('merges role rotations for one contract across capabilities, without repeating a step', () => {
    const r = (step: string) => ({ kind: 'rotate_roles' as const, contract: 'CM', profile: 'P', routes: [{ via: step, step }] });
    const plan = migrationPlan(report([f('mint', r('a')), f('freeze', r('b')), f('change_sac_admin', r('a'))]));
    expect(plan).toHaveLength(1);
    expect(plan[0]!.remedy).toMatchObject({ routes: [{ step: 'a' }, { step: 'b' }] });
    expect(plan[0]!.capabilities).toEqual(['mint', 'freeze', 'change_sac_admin']);
  });

  it('says so when there is nothing to do', () => {
    expect(renderPlan(migrationPlan(report([f('mint', undefined, 'no')])))).toMatch(/Nothing to migrate/);
  });
});

describe('remedyHint', () => {
  const ctx = { subject: `TEST:${ISSUER}`, network: 'testnet', sacId: SAC, sacAdminKind: 'none' as const };

  it('lock: offers waiting for Stage 2 before the permanent lock, and deploys the SAC first when there is none', () => {
    const h = remedyHint(lock, ctx);
    const i = (re: RegExp) => h.steps.findIndex((s) => re.test(s));
    expect(i(/contract asset deploy --asset TEST:/)).toBe(1);
    expect(i(/Option A.*Q1 2027/)).toBe(0);
    expect(i(/set_admin --new_admin PQ_ACCOUNT/)).toBe(2);
    // One step holds both removals: split over transactions, a multisig issuer locks itself half way.
    expect(i(/--signer GSECOND --signer-weight 0.*--build-only.*--master-weight 0.*tx sign.*tx send/)).toBe(3);
    expect(h.cautions.join(' ')).toMatch(/one transaction at a time/);
    expect(h.steps.some((s) => s.includes(`--signer ${ISSUER} `))).toBe(false);
    expect(h.cautions.join(' ')).toMatch(/permanent/);
  });

  it('lock: a single-key issuer needs one operation, and a disabled master key is left alone', () => {
    expect(lockCommand('testnet', 'GI', ['GI'])).toBe('stellar tx new set-options --master-weight 0 --source-account GI --network testnet');
    expect(lockCommand('testnet', 'GI', ['GA', 'GB'])).not.toMatch(/master-weight/);
    // stellar-cli refuses `tx operation add` without a source account.
    const parts = lockCommand('testnet', 'GI', ['GI', 'GA', 'GB']).split(' | ');
    expect(parts[0]).toContain('--inclusion-fee 300');
    expect(parts.slice(0, 3).every((c) => c.includes('--source-account GI --network testnet'))).toBe(true);
  });

  it('lock with a SAC already deployed does not redeploy it', () => {
    expect(remedyHint(lock, { ...ctx, sacAdminKind: 'smart_account' }).steps.some((s) => /asset deploy|set_admin/.test(s))).toBe(false);
  });

  it('move_sac_admin is signed by the current admin and names the pinned testnet ML-DSA verifier', () => {
    const h = remedyHint({ ...move, from: 'GADMIN', isIssuer: false }, ctx);
    expect(h.steps.join('\n')).toMatch(new RegExp(`--id ${SAC} --source-account GADMIN --network testnet -- set_admin`));
    expect(h.steps[0]).toMatch(/CDV5DSETQOPMFHGFE2J4CAY3ZCGLJEB2LX33NPJMA3GG3YAW6VWTZQ7G/);
    expect(remedyHint(move, { ...ctx, network: 'mainnet' }).steps[0]).toMatch(/none is pinned on mainnet/);
  });

  it('verify_build never suggests the path is safe yet', () => {
    expect(remedyHint({ kind: 'verify_build', contract: 'CX', wasmHash: 'ab' }, ctx).cautions[0]).toMatch(/never reports SAFE/);
  });
});
