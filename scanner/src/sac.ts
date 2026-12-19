/**
 * Reads who administers an asset's Stellar Asset Contract (SAC).
 *
 * The SAC keeps its admin in instance storage under the key
 * `Vec[Symbol("Admin")]`. If the SAC was never deployed, the classic issuer
 * is the only authority and there is no SAC admin to check.
 *
 * Only an RPC answer of "no such ledger entry" counts as "not deployed".
 * Anything else we cannot interpret is `unreadable`, so the verdict cannot
 * come out SAFE on incomplete information.
 */
import { Address, Asset, Contract, rpc, xdr } from '@stellar/stellar-sdk';
import type { SacAdmin } from './types.js';

export function sacContractId(code: string, issuer: string, passphrase: string): string {
  return new Asset(code, issuer).contractId(passphrase);
}

function isAdminKey(key: xdr.ScVal): boolean {
  if (!xdr.isUnionVariant(key, 'scvVec')) return false;
  const vec = key.vec ?? [];
  const first = vec[0];
  return vec.length === 1 && first !== undefined && xdr.isUnionVariant(first, 'scvSymbol') && first.value === 'Admin';
}

/** Exported for tests: finds the Admin entry in a SAC instance storage map. */
export function adminFromInstanceStorage(storage: xdr.ScMapEntry[] | null | undefined): string | undefined {
  const entry = (storage ?? []).find((e) => isAdminKey(e.key));
  return entry ? Address.fromScVal(entry.val).toString() : undefined;
}

/** The one RPC call readSacAdmin needs; injectable for tests. */
export interface LedgerEntryReader {
  getLedgerEntries(...keys: xdr.LedgerKey[]): Promise<{ entries: { val: xdr.LedgerEntryData }[] }>;
}

/**
 * Describes any thrown value. The SDK rejects with plain objects such as
 * `{ code: 404, message }`, which `String()` turns into "[object Object]".
 */
export function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'object' && err !== null) {
    const { code, message } = err as { code?: unknown; message?: unknown };
    if (typeof message === 'string') return code === undefined ? message : `${message} (code ${String(code)})`;
    try {
      return JSON.stringify(err);
    } catch {
      /* fall through */
    }
  }
  return String(err);
}

/** Exported for tests: interprets the instance ledger entry of a SAC address. */
export function sacAdminFromEntries(entries: { val: xdr.LedgerEntryData }[]): SacAdmin {
  const first = entries[0];
  // The RPC returns no entry for a key that does not exist: no SAC deployed.
  if (!first) return { kind: 'none' };

  const data = first.val;
  if (!xdr.isUnionVariant(data, 'contractData')) {
    return { kind: 'unreadable', reason: `expected a contract data entry, got ${data.type}` };
  }
  const val = data.contractData.val;
  if (!xdr.isUnionVariant(val, 'scvContractInstance')) {
    return { kind: 'unreadable', reason: `expected a contract instance, got ${val.type}` };
  }
  const instance = val.instance;
  if (!xdr.isUnionVariant(instance.executable, 'contractExecutableStellarAsset')) {
    return { kind: 'unreadable', reason: `contract at the SAC address is ${instance.executable.type}, not a Stellar Asset Contract` };
  }

  const admin = adminFromInstanceStorage(instance.storage);
  if (!admin) return { kind: 'unreadable', reason: 'no Admin key in SAC instance storage' };
  return admin.startsWith('C') ? { kind: 'contract', id: admin } : { kind: 'account', id: admin };
}

export async function readSacAdmin(
  rpcUrl: string,
  contractId: string,
  client: LedgerEntryReader = new rpc.Server(rpcUrl),
): Promise<SacAdmin> {
  let entries: { val: xdr.LedgerEntryData }[];
  try {
    ({ entries } = await client.getLedgerEntries(new Contract(contractId).getFootprint()));
  } catch (err) {
    // A network or RPC failure says nothing about whether the SAC exists.
    return { kind: 'unreadable', reason: describeError(err) };
  }
  return sacAdminFromEntries(entries ?? []);
}
