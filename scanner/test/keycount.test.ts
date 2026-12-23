import { describe, expect, it } from 'vitest';
import { analyseKeyCounts, countKeys, describeKeyCount, explainKeyCount, type Auth } from '../src/keycount.js';
import type { AccountSigner, ClassicAccount, ContextRule, KeyKind, SacAdmin, SmartAccount } from '../src/types.js';

type S = [key: string, weight: number, kind?: KeyKind];
const account = (id: string, signers: S[], t: [number, number, number] = [0, 0, 0], flags: Partial<ClassicAccount['flags']> = {}): ClassicAccount => ({
  id,
  signers: signers.map(([key, weight, kind = 'ed25519']) => ({ key, weight, kind })),
  thresholds: { low: t[0], med: t[1], high: t[2] },
  flags: { authRequired: false, authRevocable: false, authImmutable: false, authClawbackEnabled: false, ...flags },
});
const NONE: SacAdmin = { kind: 'none' };
const mint = (a: ClassicAccount, admin: SacAdmin = NONE) => analyseKeyCounts(a, admin, 'CSAC').mint!;
const exact = (n: number, keys: string[]) => ({ min: n, max: n, keys });
const lockedIssuer = account('I', [['I', 0]]);
const twoOfFour = account('I', [['A', 1], ['B', 1], ['C', 1], ['D', 1], ['I', 0]], [2, 2, 2]);

const rule = (signers: AccountSigner[], over: Partial<ContextRule> = {}): ContextRule => ({ id: 0, name: 'r', context: { kind: 'default' }, signers, policies: [], ...over });
const smart = (...rules: ContextRule[]): SacAdmin => ({ kind: 'smart_account', id: 'CACC', smart: { id: 'CACC', wasmHash: 'ff', asOfLedger: 10, rules } satisfies SmartAccount });
const ext = (key: string, scheme: 'ml_dsa' | 'ed25519' = 'ml_dsa'): AccountSigner => ({ kind: 'external', verifier: 'CV', scheme, key });

describe('classic issuers', () => {
  it('one key, a 2-of-4 multisig (mainnet USDC shape) and a locked issuer (mainnet AQUA shape)', () => {
    expect(mint(account('I', [['I', 1]]))).toEqual(exact(1, ['I']));
    expect(mint(twoOfFour)).toEqual(exact(2, ['A', 'B']));
    expect(mint(lockedIssuer)).toEqual({ min: null, max: null, keys: [] });
  });

  it('counts weight, not signers: one heavy key beats three light ones', () => {
    expect(mint(account('I', [['A', 1], ['B', 1], ['C', 1], ['H', 3]], [3, 3, 3]))).toEqual(exact(1, ['H']));
  });

  it('a high threshold below medium is the cheaper way in, since it can lower the others', () => {
    expect(mint(account('I', [['A', 1], ['B', 1], ['C', 1]], [1, 3, 2]))).toMatchObject({ max: 2 });
  });

  it('a pre-authorised transaction is not a key, so it only widens the range', () => {
    expect(mint(account('I', [['A', 1], ['B', 1], ['T', 1, 'preauth_tx']], [2, 2, 2]))).toEqual({ min: 1, max: 2, keys: ['A', 'B'] });
  });

  it('lists freeze and clawback only when the issuer flags allow them', () => {
    expect(Object.keys(analyseKeyCounts(twoOfFour, NONE))).toEqual(['take_over_issuer', 'mint']);
    const flagged = account('I', [['A', 1], ['B', 1]], [1, 2, 2], { authRevocable: true, authClawbackEnabled: true });
    expect(analyseKeyCounts(flagged, NONE)).toMatchObject({ freeze: { max: 1 }, clawback: { max: 2 } });
  });
});

describe('through the SAC admin', () => {
  it('the easiest route wins: a one-key SAC admin undoes a 2-of-4 issuer', () => {
    expect(mint(twoOfFour, { kind: 'account', id: 'X', account: account('X', [['X', 1]]) })).toEqual(exact(1, ['X']));
  });

  it('an untraced admin gives an upper bound, or no number when the issuer is locked', () => {
    expect(mint(twoOfFour, { kind: 'contract', id: 'CX' })).toEqual({ min: 0, max: 2, keys: ['A', 'B'] });
    expect(mint(lockedIssuer, { kind: 'contract', id: 'CX' })).toEqual({ min: 0, max: null, keys: [] });
    expect(mint(lockedIssuer, { kind: 'unreadable', reason: 'x' }).max).toBeNull();
    expect(mint(lockedIssuer, { kind: 'account', id: 'GMISSING' })).toMatchObject({ min: 0, max: null });
  });

  it('a route needing two roles counts a shared key once', () => {
    const h = (id: string, k: string) => ({ kind: 'account' as const, id, account: account(id, [[k, 1]]) });
    const managed = (a: string, b: string): SacAdmin => ({ kind: 'managed', id: 'CM', profile: 'P', source: 's', routes: [{ capability: 'mint', via: 'v', holders: [h('R1', a), h('R2', b)] }] });
    expect(mint(lockedIssuer, managed('A', 'B'))).toEqual(exact(2, ['A', 'B']));
    expect(mint(lockedIssuer, managed('A', 'A'))).toEqual(exact(1, ['A']));
  });

  it('taking the admin role first counts as a way to mint', () => {
    const admin: SacAdmin = { kind: 'managed', id: 'CM', profile: 'P', source: 's', routes: [{ capability: 'change_sac_admin', via: 'v', holders: [{ kind: 'account', id: 'R', account: account('R', [['K', 1]]) }] }] };
    expect(mint(lockedIssuer, admin)).toEqual(exact(1, ['K']));
  });
});

describe('smart accounts', () => {
  it('needs every signer of a rule, but only the easiest rule; ML-DSA keys can be stolen too', () => {
    expect(mint(lockedIssuer, smart(rule([ext('P'), ext('Q')])))).toEqual(exact(2, ['P', 'Q']));
    expect(mint(lockedIssuer, smart(rule([ext('P'), ext('Q')]), rule([ext('E', 'ed25519')], { id: 1 })))).toEqual(exact(1, ['E']));
  });

  it('policies, unpinned verifiers and nested contracts are untraced; no signers means no key is needed', () => {
    for (const r of [rule([ext('P')], { policies: ['CPOL'] }), rule([{ kind: 'external', verifier: 'CV', key: 'P' }]), rule([{ kind: 'delegated', holder: { kind: 'contract', id: 'CX' } }])]) {
      expect(mint(lockedIssuer, smart(r))).toMatchObject({ min: 0, max: null });
    }
    expect(mint(lockedIssuer, smart(rule([])))).toEqual(exact(0, []));
  });

  it('an expired rule does not count', () => {
    expect(mint(lockedIssuer, smart(rule([ext('P')], { validUntil: 9 })))).toMatchObject({ min: null, max: null });
  });
});

describe('countKeys', () => {
  it('past the search limit it returns sound bounds instead of a guess', () => {
    const a: Auth = { kind: 'weight', needed: 6, members: Array.from({ length: 12 }, (_, i) => ({ auth: { kind: 'key', key: `K${i}` }, weight: 1 })) };
    const k = countKeys(a, 50);
    expect(k.min!).toBeLessThanOrEqual(6);
    expect(k.max).toBe(6);
    expect(k.min).not.toBe(k.max);
    expect(countKeys(a)).toMatchObject({ min: 6, max: 6 });
  });
});

describe('wording', () => {
  it('never turns an unknown into a number or a clean bill of health', () => {
    expect([[1, 1], [2, 2], [0, 2], [null, null], [0, null]].map(([min, max]) => describeKeyCount({ min: min!, max: max!, keys: [] }))).toEqual(['1 key', '2 keys', 'at most 2 keys', 'no key can', 'not known']);
    expect(explainKeyCount({ min: 0, max: 0, keys: [] })).toMatch(/No signature is needed/);
    expect(explainKeyCount({ min: 0, max: 2, keys: [] })).toMatch(/could take fewer/);
  });
});
