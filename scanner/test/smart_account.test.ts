import { Address, Contract, Keypair, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { analyseAsset, ruleApplies, smartAccountFinding } from '../src/authority.js';
import { isMismatch, readSmartAccount, smartAccountShape } from '../src/smart_account.js';
import type { AccountSigner, ClassicAccount, ContextRule, SmartAccount } from '../src/types.js';
import type { PinnedVerifier } from '../src/verifiers.js';

const c = (n: number) => Address.contract(Buffer.alloc(32, n)).toString();
const SAC = c(1);
const ACCOUNT = c(2);
const MLDSA_VERIFIER = c(3);
const ED_VERIFIER = c(4);
const OTHER = c(5);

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

// ---- reading from ledger storage -------------------------------------------

const sym = (s: string) => xdr.ScVal.scvSymbol(s);
const u32 = (n: number) => xdr.ScVal.scvU32(n);
const addr = (a: string) => Address.fromString(a).toScVal();
const vec = (...v: xdr.ScVal[]) => xdr.ScVal.scvVec(v);
const struct = (fields: Record<string, xdr.ScVal>) =>
  xdr.ScVal.scvMap(Object.keys(fields).sort().map((k) => new xdr.ScMapEntry({ key: sym(k), val: fields[k]! })));
const instanceKeys = (nextId: number, count: number, more: [string, xdr.ScVal][] = []) => [
  new xdr.ScMapEntry({ key: vec(sym('Count')), val: u32(count) }),
  new xdr.ScMapEntry({ key: vec(sym('NextId')), val: u32(nextId) }),
  new xdr.ScMapEntry({ key: vec(sym('NextPolicyId')), val: u32(0) }),
  new xdr.ScMapEntry({ key: vec(sym('NextSignerId')), val: u32(2) }),
  ...more.map(([k, v]) => new xdr.ScMapEntry({ key: vec(sym(k)), val: v })),
];

function dataEntry(contract: string, key: xdr.ScVal, val: xdr.ScVal, durability = xdr.ContractDataDurability.persistent) {
  return xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({ ext: xdr.ExtensionPoint.v0(), contract: Address.fromString(contract).toScAddress(), key, durability, val }),
  );
}
function instanceEntry(contract: string, wasmHex: string) {
  return dataEntry(
    contract,
    xdr.ScVal.scvLedgerKeyContractInstance(),
    xdr.ScVal.scvContractInstance(
      new xdr.ScContractInstance({ executable: xdr.ContractExecutable.contractExecutableWasm(Buffer.from(wasmHex, 'hex')), storage: [] }),
    ),
  );
}
function ledgerKey(contract: string, key: xdr.ScVal): string {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({ contract: Address.fromString(contract).toScAddress(), key, durability: xdr.ContractDataDurability.persistent }),
  ).toXDR('base64');
}

/** An in-memory ledger answering getLedgerEntries like RPC: only the keys that exist. */
function ledger(entries: [string, xdr.LedgerEntryData][]) {
  const store = new Map(entries);
  return {
    getLedgerEntries: async (...keys: xdr.LedgerKey[]) => ({
      entries: keys.flatMap((k) => {
        const v = store.get(k.toXDR('base64'));
        return v ? [{ val: v }] : [];
      }),
    }),
  };
}

const ruleData = (name: string, context: xdr.ScVal, signerIds: number[], validUntil?: number) =>
  struct({
    context_type: context,
    name: xdr.ScVal.scvString(name),
    policy_ids: vec(),
    signer_ids: vec(...signerIds.map(u32)),
    valid_until: validUntil === undefined ? xdr.ScVal.scvVoid() : u32(validUntil),
  });
const signerData = (signer: xdr.ScVal) => struct({ count: u32(1), signer });

describe('reading an OpenZeppelin smart account', () => {
  const MLDSA_HASH = '5c'.repeat(32);
  const pinned: Record<string, PinnedVerifier> = { [MLDSA_HASH]: { scheme: 'ml_dsa', source: 'test', seenAt: 'test' } };
  const g = Keypair.random().publicKey();

  const fullLedger = () =>
    ledger([
      [ledgerKey(ACCOUNT, vec(sym('ContextRuleData'), u32(0))), dataEntry(ACCOUNT, vec(sym('ContextRuleData'), u32(0)), ruleData('pq', vec(sym('Default')), [0]))],
      [ledgerKey(ACCOUNT, vec(sym('ContextRuleData'), u32(1))), dataEntry(ACCOUNT, vec(sym('ContextRuleData'), u32(1)), ruleData('sac', vec(sym('CallContract'), addr(SAC)), [1], 500))],
      [ledgerKey(ACCOUNT, vec(sym('SignerData'), u32(0))), dataEntry(ACCOUNT, vec(sym('SignerData'), u32(0)), signerData(vec(sym('External'), addr(MLDSA_VERIFIER), xdr.ScVal.scvBytes(Buffer.alloc(32, 1)))))],
      [ledgerKey(ACCOUNT, vec(sym('SignerData'), u32(1))), dataEntry(ACCOUNT, vec(sym('SignerData'), u32(1)), signerData(vec(sym('Delegated'), addr(g))))],
      [new Contract(MLDSA_VERIFIER).getFootprint().toXDR('base64'), instanceEntry(MLDSA_VERIFIER, MLDSA_HASH)],
    ]);

  it('recognises the instance layout and nothing else', () => {
    expect(smartAccountShape(instanceKeys(3, 2))).toEqual({ nextId: 3, count: 2 });
    expect(isMismatch(smartAccountShape(instanceKeys(3, 2, [['Owner', addr(g)]])))).toBe(true);
    expect(isMismatch(smartAccountShape([]))).toBe(true);
  });

  it('reads rules, signers and verifier schemes (pinned by wasm hash)', async () => {
    const r = await readSmartAccount(fullLedger(), ACCOUNT, 'aa'.repeat(32), instanceKeys(2, 2), 123, pinned);
    if (isMismatch(r)) throw new Error(r.mismatch);
    expect(r.rules).toHaveLength(2);
    expect(r.rules[0]).toMatchObject({ id: 0, name: 'pq', context: { kind: 'default' }, signers: [{ kind: 'external', verifier: MLDSA_VERIFIER, scheme: 'ml_dsa' }] });
    expect(r.rules[1]).toMatchObject({ id: 1, context: { kind: 'call', contract: SAC }, validUntil: 500, signers: [{ kind: 'delegated', holder: { kind: 'account', id: g } }] });
  });

  it('does not trust a verifier whose wasm hash is not pinned', async () => {
    const r = await readSmartAccount(fullLedger(), ACCOUNT, 'aa'.repeat(32), instanceKeys(2, 2), 123, {});
    if (isMismatch(r)) throw new Error(r.mismatch);
    expect(r.rules[0]!.signers[0]).toEqual({ kind: 'external', verifier: MLDSA_VERIFIER, wasmHash: MLDSA_HASH });
  });

  it('an incomplete read leaves the account untraced', async () => {
    // Count says 3 rules but only 2 exist (e.g. an entry the RPC did not return).
    expect(isMismatch(await readSmartAccount(fullLedger(), ACCOUNT, 'aa', instanceKeys(3, 3), 1, pinned))).toBe(true);
    // A rule pointing at a signer entry that is missing.
    const noSigner = ledger([
      [ledgerKey(ACCOUNT, vec(sym('ContextRuleData'), u32(0))), dataEntry(ACCOUNT, vec(sym('ContextRuleData'), u32(0)), ruleData('x', vec(sym('Default')), [7]))],
    ]);
    const r = await readSmartAccount(noSigner, ACCOUNT, 'aa', instanceKeys(1, 1), 1, pinned);
    expect(isMismatch(r) && r.mismatch).toMatch(/signer 7 is missing/);
  });
});
