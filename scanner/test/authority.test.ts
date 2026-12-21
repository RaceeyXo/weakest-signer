import { describe, expect, it } from 'vitest';
import { Address, Keypair } from '@stellar/stellar-sdk';
import { analyseAsset, analyseThreshold, routeFinding, ruleApplies, smartAccountFinding } from '../src/authority.js';
import { signerKind } from '../src/horizon.js';
import type { AccountSigner, ClassicAccount, ContextRule, Holder, Route, SacAdmin, SmartAccount } from '../src/types.js';

const ISSUER = 'GISSUERXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX';

function issuer(over: Partial<ClassicAccount> = {}): ClassicAccount {
  return {
    id: ISSUER,
    signers: [{ key: ISSUER, kind: 'ed25519', weight: 1 }],
    thresholds: { low: 0, med: 0, high: 0 },
    flags: { authRequired: false, authRevocable: false, authImmutable: false, authClawbackEnabled: false },
    ...over,
  };
}

const locked = (over: Partial<ClassicAccount> = {}) =>
  issuer({ signers: [{ key: ISSUER, kind: 'ed25519', weight: 0 }], ...over });

describe('analyseThreshold', () => {
  it('treats threshold 0 as needing weight 1', () => {
    expect(analyseThreshold(issuer(), 'med').needed).toBe(1);
  });

  it('a hash signer cannot be forged with Shor', () => {
    const acc = issuer({
      signers: [
        { key: ISSUER, kind: 'ed25519', weight: 1 },
        { key: 'XHASH', kind: 'sha256_hash', weight: 2 },
      ],
      thresholds: { low: 2, med: 2, high: 3 },
    });
    expect(analyseThreshold(acc, 'med').forgeable).toBe('no');
    expect(analyseThreshold(acc, 'high').forgeable).toBe('no');
  });

  it('ignores zero-weight signers when deciding if the account is locked', () => {
    expect(analyseThreshold(locked(), 'high').reachable).toBe(false);
  });
});

describe('analyseAsset', () => {
  it('an unlocked Ed25519 issuer is EXPOSED', () => {
    const r = analyseAsset(issuer(), { kind: 'none' });
    expect(r.verdict).toBe('EXPOSED');
    expect(r.findings.find((f) => f.capability === 'mint')?.forgeable).toBe('yes');
  });

  it('only lists freeze and clawback when the issuer flags allow them', () => {
    const plain = analyseAsset(issuer(), { kind: 'none' });
    expect(plain.findings.map((f) => f.capability)).not.toContain('clawback');
    const strict = analyseAsset(issuer({ flags: { authRequired: true, authRevocable: true, authImmutable: false, authClawbackEnabled: true } }), { kind: 'none' });
    expect(strict.findings.map((f) => f.capability)).toEqual(expect.arrayContaining(['freeze', 'clawback']));
  });

  it('a fully locked issuer with no SAC is SAFE (fixed supply, nothing to forge)', () => {
    expect(analyseAsset(locked(), { kind: 'none' }).verdict).toBe('SAFE');
  });

  it('a locked issuer whose SAC admin is still the issuer is SAFE', () => {
    expect(analyseAsset(locked(), { kind: 'account', id: ISSUER }).verdict).toBe('SAFE');
  });

  it('a locked issuer handing the SAC to a contract is UNKNOWN until contracts are traced', () => {
    const r = analyseAsset(locked(), { kind: 'contract', id: 'CADMINCONTRACT' });
    expect(r.verdict).toBe('UNKNOWN');
  });

  it('a locked issuer handing the SAC to another Ed25519 account is EXPOSED', () => {
    const admin: ClassicAccount = issuer({ id: 'GADMIN', signers: [{ key: 'GADMIN', kind: 'ed25519', weight: 1 }] });
    const r = analyseAsset(locked(), { kind: 'account', id: 'GADMIN', account: admin });
    expect(r.verdict).toBe('EXPOSED');
    expect(r.findings.find((f) => f.capability === 'change_sac_admin')?.forgeable).toBe('yes');
  });

  it('never says SAFE when the SAC admin is unreadable', () => {
    expect(analyseAsset(locked(), { kind: 'unreadable', reason: 'rpc down' }).verdict).toBe('UNKNOWN');
  });
});

describe('admin contracts traced through a profile', () => {
  const ed = (id: string): Holder => ({ kind: 'account', id, account: issuer({ id, signers: [{ key: id, kind: 'ed25519', weight: 1 }] }) });
  const lockedHolder = (id: string): Holder => ({ kind: 'account', id, account: locked({ id }) });
  const contract = (id: string): Holder => ({ kind: 'contract', id });
  const managed = (routes: Route[]): SacAdmin => ({ kind: 'managed', id: 'CMANAGER', profile: 'Test', source: 'test', routes });
  const everyCap = (holders: Holder[]): Route[] =>
    (['mint', 'change_sac_admin'] as const).map((capability) => ({ capability, via: 'upgrade', holders }));

  it('one forgeable route is enough: an Ed25519 admin role makes a locked issuer EXPOSED', () => {
    const r = analyseAsset(locked(), managed([...everyCap([lockedHolder('GSAFE')]), ...everyCap([ed('GWEAK')])]));
    expect(r.verdict).toBe('EXPOSED');
    const mint = r.findings.find((f) => f.capability === 'mint' && f.forgeable === 'yes')!;
    expect(mint.path).toContain('upgrade');
    expect(mint.reason).toMatch(/1 of 2 routes forgeable/);
  });

  it('a route needing several roles is open only if every one is forgeable', () => {
    expect(routeFinding({ capability: 'mint', via: 'v', holders: [ed('GA'), ed('GB')] }).forgeable).toBe('yes');
    expect(routeFinding({ capability: 'mint', via: 'v', holders: [ed('GA'), lockedHolder('GB')] }).forgeable).toBe('no');
    expect(routeFinding({ capability: 'mint', via: 'v', holders: [ed('GA'), contract('CB')] }).forgeable).toBe('unknown');
    expect(routeFinding({ capability: 'mint', via: 'v', holders: [] }).forgeable).toBe('unknown');
  });

  it('a role held by a contract, or by a G-address we could not load, is unknown', () => {
    expect(analyseAsset(locked(), managed(everyCap([contract('CROLE')]))).verdict).toBe('UNKNOWN');
    expect(analyseAsset(locked(), managed(everyCap([{ kind: 'account', id: 'GMISSING' }]))).verdict).toBe('UNKNOWN');
  });

  it('never SAFE through a profiled contract, even when every route is closed', () => {
    const r = analyseAsset(locked(), managed(everyCap([lockedHolder('GSAFE')])));
    expect(r.verdict).toBe('UNKNOWN');
    expect(r.findings.find((f) => f.capability === 'mint' && f.path[0]?.startsWith('SAC admin'))?.reason).toMatch(/not tied to a verified build/);
    expect(analyseAsset(locked(), managed([])).verdict).toBe('UNKNOWN');
  });

  it('an untraced contract keeps the reason the tracer gave', () => {
    const r = analyseAsset(locked(), { kind: 'contract', id: 'CX', reason: 'wasm abc… has no known profile' });
    expect(r.findings[r.findings.length - 1]?.reason).toBe('wasm abc… has no known profile');
  });
});


// ---- OpenZeppelin smart accounts --------------------------------------------

const cid = (n: number) => Address.contract(Buffer.alloc(32, n)).toString();
const SAC = cid(1);
const ACCOUNT = cid(2);
const MLDSA_VERIFIER = cid(3);
const ED_VERIFIER = cid(4);
const OTHER = cid(5);
const c = cid;

const edAccount = (id: string): ClassicAccount => ({
  id,
  signers: [{ key: id, kind: 'ed25519', weight: 1 }],
  thresholds: { low: 0, med: 0, high: 0 },
  flags: { authRequired: false, authRevocable: false, authImmutable: false, authClawbackEnabled: false },
});
const lockedIssuer = (): ClassicAccount => ({ ...edAccount('GISSUER'), signers: [{ key: 'GISSUER', kind: 'ed25519', weight: 0 }] });

const mldsa: AccountSigner = { kind: 'external', verifier: MLDSA_VERIFIER, scheme: 'ml_dsa' };
const edExternal: AccountSigner = { kind: 'external', verifier: ED_VERIFIER, scheme: 'ed25519' };
const unpinned: AccountSigner = { kind: 'external', verifier: OTHER, wasmHash: 'ff'.repeat(32) };
const gKey = Keypair.random().publicKey();
const delegatedEd: AccountSigner = { kind: 'delegated', holder: { kind: 'account', id: gKey, account: edAccount(gKey) } };

const rule = (over: Partial<ContextRule> = {}): ContextRule => ({
  id: 0,
  name: 'default',
  context: { kind: 'default' },
  signers: [mldsa],
  policies: [],
  ...over,
});
const account = (rules: ContextRule[], asOfLedger = 100): SmartAccount => ({ id: ACCOUNT, wasmHash: 'f9'.repeat(32), asOfLedger, rules });
const verdict = (smart: SmartAccount) => analyseAsset(lockedIssuer(), { kind: 'smart_account', id: ACCOUNT, smart }, SAC).verdict;

describe('smart account analysis (OZ do_check_auth semantics)', () => {
  it('an account whose only rule needs an ML-DSA signer is UNKNOWN, never SAFE', () => {
    const f = smartAccountFinding('mint', account([rule()]), SAC);
    expect(f.forgeable).toBe('unknown');
    expect(f.reason).toMatch(/not a verified build/);
    expect(verdict(account([rule()]))).toBe('UNKNOWN');
  });

  it('one rule an Ed25519 key can satisfy is enough: EXPOSED', () => {
    expect(verdict(account([rule(), rule({ id: 1, signers: [edExternal] })]))).toBe('EXPOSED');
    expect(verdict(account([rule({ signers: [delegatedEd] })]))).toBe('EXPOSED');
  });

  it('without policies every signer must sign, so an ML-DSA co-signer closes the rule', () => {
    expect(smartAccountFinding('mint', account([rule({ signers: [edExternal, mldsa] })]), SAC).forgeable).toBe('unknown');
    expect(verdict(account([rule({ signers: [edExternal, delegatedEd] })]))).toBe('EXPOSED');
  });

  it('call rules count only for the SAC or the account itself', () => {
    const weak = (contract: string) => rule({ id: 1, context: { kind: 'call', contract }, signers: [edExternal] });
    expect(verdict(account([rule(), weak(SAC)]))).toBe('EXPOSED');
    expect(verdict(account([rule(), weak(ACCOUNT)]))).toBe('EXPOSED'); // can add a Default rule or upgrade
    expect(verdict(account([rule(), weak(OTHER)]))).toBe('UNKNOWN');
    expect(ruleApplies(weak(OTHER), account([]), '')).toBe(true); // target unknown: assume it applies
  });

  it('expired and create-contract rules cannot authorise the call', () => {
    expect(verdict(account([rule(), rule({ id: 1, signers: [edExternal], validUntil: 99 })], 100))).toBe('UNKNOWN');
    expect(verdict(account([rule(), rule({ id: 1, signers: [edExternal], validUntil: 100 })], 100))).toBe('EXPOSED');
    expect(verdict(account([rule(), rule({ id: 1, signers: [edExternal], context: { kind: 'create' } })]))).toBe('UNKNOWN');
  });

  it('policies, unpinned verifiers and contract signers are unknown; a rule with no signers is open', () => {
    expect(smartAccountFinding('mint', account([rule({ signers: [edExternal], policies: [OTHER] })]), SAC).forgeable).toBe('unknown');
    expect(smartAccountFinding('mint', account([rule({ signers: [unpinned] })]), SAC).reason).toMatch(/not pinned/);
    expect(smartAccountFinding('mint', account([rule({ signers: [{ kind: 'delegated', holder: { kind: 'contract', id: OTHER } }] })]), SAC).forgeable).toBe('unknown');
    expect(verdict(account([rule({ signers: [] })]))).toBe('EXPOSED');
  });

  it('a smart account holding a role inside a profiled admin contract is judged by its rules', () => {
    const r = analyseAsset(lockedIssuer(), {
      kind: 'managed',
      id: c(9),
      profile: 'Test',
      source: 'test',
      routes: [{ capability: 'mint', via: 'upgrade', holders: [{ kind: 'smart_account', id: ACCOUNT, smart: account([rule({ signers: [delegatedEd] })]) }] }],
    }, SAC);
    expect(r.verdict).toBe('EXPOSED');
  });
});

describe('signerKind', () => {
  it('maps Horizon signer types', () => {
    expect(signerKind('ed25519_public_key')).toBe('ed25519');
    expect(signerKind('ed25519_signed_payload')).toBe('ed25519');
    expect(signerKind('sha256_hash')).toBe('sha256_hash');
    expect(signerKind('preauth_tx')).toBe('preauth_tx');
    expect(signerKind('something_new')).toBe('contract');
  });
});

// ---- remedies: what would close each open path ------------------------------

describe('remedies', () => {
  const edHolder = (id: string): Holder => ({ kind: 'account', id, account: issuer({ id, signers: [{ key: id, kind: 'ed25519', weight: 1 }] }) });
  const lockedH = (id: string): Holder => ({ kind: 'account', id, account: locked({ id }) });

  it('an open issuer path says lock the issuer, listing its live signers; a locked one has no remedy', () => {
    const open = analyseAsset(issuer({ signers: [{ key: ISSUER, kind: 'ed25519', weight: 1 }, { key: 'GOTHER', kind: 'ed25519', weight: 0 }] }), { kind: 'none' });
    expect(open.findings.every((f) => f.remedy?.kind === 'lock_issuer')).toBe(true);
    expect(open.findings[0]!.remedy).toEqual({ kind: 'lock_issuer', issuer: ISSUER, signers: [ISSUER] });
    expect(analyseAsset(locked(), { kind: 'none' }).findings.every((f) => f.remedy === undefined)).toBe(true);
  });

  it('a G-address SAC admin says move the SAC admin, and knows when it is the issuer', () => {
    const r = analyseAsset(issuer(), { kind: 'account', id: ISSUER }, SAC);
    const sac = r.findings.filter((f) => f.path[0]?.startsWith('SAC admin'));
    expect(sac.length).toBeGreaterThan(0);
    expect(sac.every((f) => f.remedy?.kind === 'move_sac_admin' && f.remedy.isIssuer && f.remedy.sacId === SAC)).toBe(true);
  });

  it('a profiled contract lists the rotation call of every open route, and verify_build when all are closed', () => {
    const routes: Route[] = [
      { capability: 'mint', via: 'role a', holders: [edHolder('GA')], rotate: 'rotate a' },
      { capability: 'mint', via: 'role b', holders: [edHolder('GB')], rotate: 'rotate b' },
      { capability: 'mint', via: 'role c', holders: [lockedH('GC')], rotate: 'rotate c' },
    ];
    const admin: SacAdmin = { kind: 'managed', id: 'CMANAGER', profile: 'Test', source: 'test', routes };
    const mint = analyseAsset(locked(), admin).findings.find((f) => f.capability === 'mint' && f.forgeable === 'yes')!;
    expect(mint.remedy).toEqual({
      kind: 'rotate_roles',
      contract: 'CMANAGER',
      profile: 'Test',
      routes: [
        { via: 'role a', step: 'rotate a' },
        { via: 'role b', step: 'rotate b' },
      ],
    });
    const closed: SacAdmin = { ...admin, routes: [routes[2]!] };
    const f = analyseAsset(locked(), closed).findings.filter((x) => x.capability === 'mint').at(-1)!;
    expect(f.remedy).toEqual({ kind: 'verify_build', contract: 'CMANAGER' });
  });

  it('a route held by an untraced contract asks for tracing, not rotation', () => {
    const admin: SacAdmin = {
      kind: 'managed',
      id: 'CMANAGER',
      profile: 'Test',
      source: 'test',
      routes: [{ capability: 'mint', via: 'role a', holders: [{ kind: 'contract', id: 'CROLE', reason: 'no profile' }], rotate: 'rotate a' }],
    };
    const f = analyseAsset(locked(), admin).findings.filter((x) => x.capability === 'mint').at(-1)!;
    expect(f.remedy).toEqual({ kind: 'trace_contract', contract: 'CROLE', reason: 'no profile' });
  });

  it('a smart account names the rule to fix, the policies to review, or the build to verify', () => {
    const find = (smart: SmartAccount) =>
      analyseAsset(lockedIssuer(), { kind: 'smart_account', id: ACCOUNT, smart }, SAC).findings.filter((f) => f.capability === 'mint').at(-1)!;
    expect(find(account([rule({ id: 3, name: 'ops', signers: [edExternal] })])).remedy).toEqual({
      kind: 'replace_rule_signers',
      account: ACCOUNT,
      rule: 3,
      ruleName: 'ops',
    });
    expect(find(account([rule({ id: 1, signers: [unpinned] })])).remedy?.kind).toBe('replace_rule_signers');
    expect(find(account([rule({ id: 2, policies: [OTHER] })])).remedy).toEqual({ kind: 'review_policies', account: ACCOUNT, rule: 2, policies: [OTHER] });
    expect(find(account([rule()])).remedy).toEqual({ kind: 'verify_build', contract: ACCOUNT, wasmHash: 'f9'.repeat(32) });
  });

  it('untraced and unreadable SAC admins ask for tracing and a rescan', () => {
    const t = analyseAsset(locked(), { kind: 'contract', id: 'CX', reason: 'no profile' }).findings.at(-1)!;
    expect(t.remedy).toEqual({ kind: 'trace_contract', contract: 'CX', reason: 'no profile' });
    const u = analyseAsset(locked(), { kind: 'unreadable', reason: 'rpc down' }).findings.at(-1)!;
    expect(u.remedy).toEqual({ kind: 'rescan', reason: 'rpc down' });
  });
});
