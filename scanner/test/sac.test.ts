import { Address, Keypair, Networks, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { adminFromInstanceStorage, describeError, readSacAdmin, sacContractId } from '../src/sac.js';

describe('adminFromInstanceStorage', () => {
  const admin = Keypair.random().publicKey();
  const entry = (key: xdr.ScVal, val: xdr.ScVal) => new xdr.ScMapEntry({ key, val });

  it('finds Vec[Symbol("Admin")]', () => {
    const storage = [
      entry(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AssetInfo')]), xdr.ScVal.scvVoid()),
      entry(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Admin')]), Address.fromString(admin).toScVal()),
    ];
    expect(adminFromInstanceStorage(storage)).toBe(admin);
  });

  it('returns undefined when there is no Admin entry', () => {
    expect(adminFromInstanceStorage([])).toBeUndefined();
    expect(adminFromInstanceStorage(null)).toBeUndefined();
  });
});

describe('sacContractId', () => {
  it('derives a C-address per network', () => {
    const issuer = Keypair.random().publicKey();
    const test = sacContractId('USDC', issuer, Networks.TESTNET);
    expect(test).toMatch(/^C[A-Z2-7]{55}$/);
    expect(sacContractId('USDC', issuer, Networks.PUBLIC)).not.toBe(test);
  });
});

describe('readSacAdmin', () => {
  const issuer = Keypair.random().publicKey();
  const sacId = sacContractId('USDC', issuer, Networks.TESTNET);
  const adminKey = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Admin')]);

  const instanceEntry = (executable: xdr.ContractExecutable, storage: xdr.ScMapEntry[]) =>
    xdr.LedgerEntryData.contractData(
      new xdr.ContractDataEntry({
        ext: xdr.ExtensionPoint.v0(),
        contract: Address.fromString(sacId).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
        val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({ executable, storage })),
      }),
    );
  const sac = (admin: string) =>
    instanceEntry(xdr.ContractExecutable.contractExecutableStellarAsset(), [
      new xdr.ScMapEntry({ key: adminKey, val: Address.fromString(admin).toScVal() }),
    ]);
  const reader = (entries: xdr.LedgerEntryData[]) => ({
    getLedgerEntries: async () => ({ entries: entries.map((val) => ({ val })) }),
  });
  const failing = (err: unknown) => ({
    getLedgerEntries: async () => {
      throw err;
    },
  });

  it('reports a SAC that was never deployed as none, not unreadable', async () => {
    expect(await readSacAdmin('', sacId, reader([]))).toEqual({ kind: 'none' });
  });

  it('reads a G-address admin as an account and a C-address admin as a contract', async () => {
    expect(await readSacAdmin('', sacId, reader([sac(issuer)]))).toEqual({ kind: 'account', id: issuer });
    const contract = Address.contract(Buffer.alloc(32, 7)).toString();
    expect(await readSacAdmin('', sacId, reader([sac(contract)]))).toEqual({ kind: 'contract', id: contract });
  });

  // Regression: the SDK rejects with a plain object, which used to surface as
  // "[object Object]". An RPC failure must stay unreadable, never none.
  it('an RPC failure is unreadable with a readable reason', async () => {
    const r = await readSacAdmin('', sacId, failing({ code: 404, message: 'Could not obtain contract instance from server' }));
    expect(r).toEqual({ kind: 'unreadable', reason: 'Could not obtain contract instance from server (code 404)' });
    expect(await readSacAdmin('', sacId, failing(new Error('fetch failed')))).toEqual({ kind: 'unreadable', reason: 'fetch failed' });
  });

  it('an instance that is not a Stellar Asset Contract, or has no Admin, is unreadable', async () => {
    const wasm = instanceEntry(xdr.ContractExecutable.contractExecutableWasm(Buffer.alloc(32)), [
      new xdr.ScMapEntry({ key: adminKey, val: Address.fromString(issuer).toScVal() }),
    ]);
    expect((await readSacAdmin('', sacId, reader([wasm]))).kind).toBe('unreadable');
    const noAdmin = instanceEntry(xdr.ContractExecutable.contractExecutableStellarAsset(), []);
    expect(await readSacAdmin('', sacId, reader([noAdmin]))).toEqual({
      kind: 'unreadable',
      reason: 'no Admin key in SAC instance storage',
    });
  });
});

describe('describeError', () => {
  it('never prints [object Object]', () => {
    expect(describeError({ code: 404, message: 'gone' })).toBe('gone (code 404)');
    expect(describeError({ weird: true })).toBe('{"weird":true}');
    expect(describeError('plain')).toBe('plain');
  });
});
