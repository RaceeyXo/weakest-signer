import { Address, Contract, Keypair, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { isMismatch, readSmartAccount, smartAccountShape } from '../src/smart_account.js';
import type { PinnedVerifier } from '../src/verifiers.js';

const c = (n: number) => Address.contract(Buffer.alloc(32, n)).toString();
const SAC = c(1);
const ACCOUNT = c(2);
const MLDSA_VERIFIER = c(3);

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
    expect(r.rules[0]!.signers[0]).toEqual({ kind: 'external', verifier: MLDSA_VERIFIER, wasmHash: MLDSA_HASH, key: expect.any(String) });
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
