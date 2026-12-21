import { Address, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { checkVerdict, latestKey, parseAttestation, readAttestation, verdictName } from '../src/registry.js';

const REGISTRY = 'CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2';
const scanner = new Uint8Array(32).fill(1);
const subject = new Uint8Array(32).fill(2);

const sym = (s: string) => xdr.ScVal.scvSymbol(s);
const field = (k: string, v: xdr.ScVal) => new xdr.ScMapEntry({ key: sym(k), val: v });
const attestationVal = (verdict = 1, hash = new Uint8Array(32).fill(0xab)) =>
  xdr.ScVal.scvMap([
    field('recorded_ledger', xdr.ScVal.scvU32(110)),
    field('report_hash', xdr.ScVal.scvBytes(Buffer.from(hash))),
    field('scanned_ledger', xdr.ScVal.scvU32(100)),
    field('verdict', xdr.ScVal.scvU32(verdict)),
  ]);
const entry = (val: xdr.ScVal) =>
  xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: Address.fromString(REGISTRY).toScAddress(),
      key: xdr.ScVal.scvVoid(),
      durability: xdr.ContractDataDurability.persistent,
      val,
    }),
  );
const reader = (result: () => Promise<{ entries: { val: xdr.LedgerEntryData }[] }>) => ({ getLedgerEntries: result });

describe('latestKey', () => {
  it('is DataKey::Latest(scanner_id, subject) in persistent storage', () => {
    const key = latestKey(REGISTRY, scanner, subject);
    expect(xdr.isUnionVariant(key, 'contractData')).toBe(true);
    const cd = (key as unknown as { contractData: xdr.LedgerKeyContractData }).contractData;
    expect(cd.durability).toBe(xdr.ContractDataDurability.persistent);
    expect(
      cd.key.equals(
        xdr.ScVal.scvVec([sym('Latest'), xdr.ScVal.scvBytes(Buffer.from(scanner)), xdr.ScVal.scvBytes(Buffer.from(subject))]),
      ),
    ).toBe(true);
  });

  it('rejects ids that are not 32 bytes', () => {
    expect(() => latestKey(REGISTRY, new Uint8Array(31), subject)).toThrow();
  });
});

describe('parseAttestation', () => {
  it('reads the four fields', () => {
    expect(parseAttestation(attestationVal())).toEqual({
      verdict: 1,
      reportHash: 'ab'.repeat(32),
      scannedLedger: 100,
      recordedLedger: 110,
    });
  });

  it('refuses a malformed struct', () => {
    expect(parseAttestation(xdr.ScVal.scvU32(1))).toHaveProperty('reason');
    expect(parseAttestation(attestationVal(1, new Uint8Array(31)))).toHaveProperty('reason');
  });
});

describe('readAttestation', () => {
  it('finds, misses and fails distinctly', async () => {
    const found = await readAttestation(reader(async () => ({ entries: [{ val: entry(attestationVal(2)) }] })), REGISTRY, scanner, subject);
    expect(found).toMatchObject({ kind: 'found', attestation: { verdict: 2 } });
    expect(await readAttestation(reader(async () => ({ entries: [] })), REGISTRY, scanner, subject)).toEqual({ kind: 'none' });
    const failed = await readAttestation(
      reader(() => Promise.reject({ code: 500, message: 'boom' })),
      REGISTRY,
      scanner,
      subject,
    );
    expect(failed).toEqual({ kind: 'unreadable', reason: 'boom (code 500)' });
  });
});

describe('checkVerdict', () => {
  const att = { verdict: 0, reportHash: '', scannedLedger: 100, recordedLedger: 101 };
  it('mirrors the contract: missing or stale is UNKNOWN', () => {
    expect(checkVerdict(undefined, 200, 1000)).toBe(2);
    expect(checkVerdict(att, 150, 50)).toBe(0);
    expect(checkVerdict(att, 151, 50)).toBe(2);
    expect(checkVerdict(att, 90, 0)).toBe(0);
  });
  it('names verdict codes', () => {
    expect(verdictName(1)).toBe('EXPOSED');
    expect(verdictName(9)).toBeUndefined();
  });
});
