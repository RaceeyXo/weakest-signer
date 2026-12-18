import { Address, Keypair, Networks, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { adminFromInstanceStorage, sacContractId } from '../src/sac.js';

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
