/**
 * Reads who administers an asset's Stellar Asset Contract (SAC).
 *
 * The SAC keeps its admin in instance storage under the key
 * `Vec[Symbol("Admin")]`. If the SAC was never deployed, the classic issuer
 * is the only authority and there is no SAC admin to check.
 */
import { Address, Asset, rpc, xdr } from '@stellar/stellar-sdk';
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

export async function readSacAdmin(rpcUrl: string, contractId: string): Promise<SacAdmin> {
  const server = new rpc.Server(rpcUrl);
  let instance: xdr.ScContractInstance;
  try {
    instance = await server.getContractInstance(contractId);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    // The RPC reports a missing instance as an error: no SAC deployed.
    if (/not found|404/i.test(msg)) return { kind: 'none' };
    return { kind: 'unreadable', reason: msg };
  }

  const admin = adminFromInstanceStorage(instance.storage);
  if (!admin) {
    return { kind: 'unreadable', reason: 'no Admin key in SAC instance storage' };
  }
  return admin.startsWith('C') ? { kind: 'contract', id: admin } : { kind: 'account', id: admin };
}
