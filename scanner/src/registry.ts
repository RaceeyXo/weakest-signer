/**
 * Reads attestations from the registry without a key or a transaction: the
 * newest attestation for (scanner, subject) is one persistent ledger entry
 * under `DataKey::Latest(scanner_id, subject)`. `checkVerdict` mirrors the
 * contract's `check`, so a page can show what an integrating contract sees.
 */
import { Address, xdr } from '@stellar/stellar-sdk';
import { describeError, type LedgerEntryReader } from './sac.js';
import { VERDICT_CODE, type Verdict } from './types.js';

export interface Attestation {
  verdict: number;
  reportHash: string;
  scannedLedger: number;
  recordedLedger: number;
}

export type AttestationRead = { kind: 'found'; attestation: Attestation } | { kind: 'none' } | { kind: 'unreadable'; reason: string };

/** The ledger key of `DataKey::Latest(scanner_id, subject)`. */
export function latestKey(registryId: string, scannerId: Uint8Array, subject: Uint8Array): xdr.LedgerKey {
  if (scannerId.length !== 32 || subject.length !== 32) throw new Error('scanner id and subject must be 32 bytes');
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(registryId).toScAddress(),
      key: xdr.ScVal.scvVec([
        xdr.ScVal.scvSymbol('Latest'),
        xdr.ScVal.scvBytes(Buffer.from(scannerId)),
        xdr.ScVal.scvBytes(Buffer.from(subject)),
      ]),
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** Parses the `Attestation` struct (an ScMap with symbol keys). */
export function parseAttestation(val: xdr.ScVal): Attestation | { reason: string } {
  if (!xdr.isUnionVariant(val, 'scvMap')) return { reason: `expected a map, got ${val.type}` };
  const fields = new Map<string, xdr.ScVal>();
  for (const e of val.map ?? []) {
    if (!xdr.isUnionVariant(e.key, 'scvSymbol')) return { reason: 'non-symbol field name' };
    fields.set(String(e.key.value), e.val);
  }
  const u32 = (name: string) => {
    const v = fields.get(name);
    return v && xdr.isUnionVariant(v, 'scvU32') ? Number(v.value) : undefined;
  };
  const verdict = u32('verdict');
  const scannedLedger = u32('scanned_ledger');
  const recordedLedger = u32('recorded_ledger');
  const rh = fields.get('report_hash');
  const reportHash = rh && xdr.isUnionVariant(rh, 'scvBytes') ? rh.value.toBytes() : undefined;
  if (verdict === undefined || scannedLedger === undefined || recordedLedger === undefined || reportHash?.length !== 32) {
    return { reason: 'attestation fields missing or of the wrong type' };
  }
  return { verdict, reportHash: hex(reportHash), scannedLedger, recordedLedger };
}

export async function readAttestation(
  client: LedgerEntryReader,
  registryId: string,
  scannerId: Uint8Array,
  subject: Uint8Array,
): Promise<AttestationRead> {
  let entries: { val: xdr.LedgerEntryData }[];
  try {
    ({ entries } = await client.getLedgerEntries(latestKey(registryId, scannerId, subject)));
  } catch (err) {
    return { kind: 'unreadable', reason: describeError(err) };
  }
  const data = entries?.[0]?.val;
  if (!data) return { kind: 'none' };
  if (!xdr.isUnionVariant(data, 'contractData')) return { kind: 'unreadable', reason: `expected contract data, got ${data.type}` };
  const parsed = parseAttestation(data.contractData.val);
  return 'reason' in parsed ? { kind: 'unreadable', reason: parsed.reason } : { kind: 'found', attestation: parsed };
}

/** Same rule as the contract's `check`: missing or too old reads as UNKNOWN. */
export function checkVerdict(att: Attestation | undefined, currentLedger: number, maxAgeLedgers: number): number {
  if (!att) return VERDICT_CODE.UNKNOWN;
  const age = Math.max(0, currentLedger - att.scannedLedger);
  return age > maxAgeLedgers ? VERDICT_CODE.UNKNOWN : att.verdict;
}

export function verdictName(code: number): Verdict | undefined {
  return (Object.keys(VERDICT_CODE) as Verdict[]).find((v) => VERDICT_CODE[v] === code);
}
