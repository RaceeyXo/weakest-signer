/**
 * Traces a SAC admin that is a contract: reads its wasm hash and storage from
 * RPC and, when the hash has a profile, turns its roles into routes.
 * Anything unrecognised or unreadable stays an untraced contract (UNKNOWN).
 */
import { Address, Contract, xdr } from '@stellar/stellar-sdk';
import { ADMIN_PROFILES, traceAdmin, type AdminProfile } from './profiles.js';
import { describeError, type LedgerEntryReader } from './sac.js';
import type { SacAdmin } from './types.js';

const toHexString = (b: Uint8Array) => Buffer.from(b).toString('hex');

function contractDataKey(contractId: string, key: xdr.ScVal, durability: 'temporary' | 'persistent'): xdr.LedgerKey {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key,
      durability: durability === 'temporary' ? xdr.ContractDataDurability.temporary : xdr.ContractDataDurability.persistent,
    }),
  );
}

export async function traceContractAdmin(
  client: LedgerEntryReader,
  adminId: string,
  sacId: string,
  profiles: Record<string, AdminProfile> = ADMIN_PROFILES,
): Promise<SacAdmin> {
  const untraced = (reason: string): SacAdmin => ({ kind: 'contract', id: adminId, reason });

  let instanceData: xdr.LedgerEntryData | undefined;
  try {
    instanceData = (await client.getLedgerEntries(new Contract(adminId).getFootprint())).entries[0]?.val;
  } catch (err) {
    return untraced(`could not read the SAC admin contract: ${describeError(err)}`);
  }
  if (!instanceData || !xdr.isUnionVariant(instanceData, 'contractData')) {
    return untraced('SAC admin contract has no instance on chain');
  }
  const val = instanceData.contractData.val;
  if (!xdr.isUnionVariant(val, 'scvContractInstance')) return untraced('SAC admin instance is malformed');
  const { executable, storage } = val.instance;
  if (!xdr.isUnionVariant(executable, 'contractExecutableWasm')) {
    return untraced(`SAC admin contract runs ${executable.type}, which is not traced`);
  }

  const wasmHash = toHexString(executable.wasmHash.toXDR());
  const profile = profiles[wasmHash];
  if (!profile) {
    return untraced(`SAC admin is a contract (wasm ${wasmHash.slice(0, 12)}…) with no known profile; its rules are not traced`);
  }

  const extra: Record<string, xdr.ScVal | undefined> = {};
  if (profile.extraKeys.length > 0) {
    let entries: { val: xdr.LedgerEntryData }[];
    try {
      ({ entries } = await client.getLedgerEntries(
        ...profile.extraKeys.map((k) => contractDataKey(adminId, k.key, k.durability)),
      ));
    } catch (err) {
      return untraced(`could not read ${profile.name} storage: ${describeError(err)}`);
    }
    for (const k of profile.extraKeys) {
      const hit = entries.find(
        (e) => xdr.isUnionVariant(e.val, 'contractData') && e.val.contractData.key.equals(k.key),
      );
      extra[k.name] = hit && xdr.isUnionVariant(hit.val, 'contractData') ? hit.val.contractData.val : undefined;
    }
  }

  return traceAdmin(profile, { id: adminId, sacId, instance: storage ?? [], extra });
}
