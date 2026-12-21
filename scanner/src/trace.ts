/**
 * Traces a SAC admin that is a contract. A contract is matched, in order, to
 *  1. an admin-contract profile pinned by wasm hash (src/profiles.ts), or
 *  2. the OpenZeppelin smart-account storage layout (src/smart_account.ts).
 * Contracts that hold roles, or sign as Delegated signers, are resolved the
 * same way, a few levels deep. Anything unrecognised or unreadable stays an
 * untraced contract, which the analysis reports as UNKNOWN.
 */
import { toHex } from './hex.js';
import { Address, Contract, xdr } from '@stellar/stellar-sdk';
import { ADMIN_PROFILES, traceAdmin, type AdminProfile } from './profiles.js';
import { describeError, type LedgerEntryReader } from './sac.js';
import { isMismatch, readSmartAccount } from './smart_account.js';
import type { Holder, SacAdmin } from './types.js';
import { VERIFIERS, type PinnedVerifier } from './verifiers.js';

const MAX_DEPTH = 2;

export interface TraceOptions {
  profiles?: Record<string, AdminProfile>;
  verifiers?: Record<string, PinnedVerifier>;
  /** Ledger the scan reads at; smart-account rules expire against it. */
  asOfLedger: number;
}

function contractDataKey(contractId: string, key: xdr.ScVal, durability: 'temporary' | 'persistent'): xdr.LedgerKey {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key,
      durability: durability === 'temporary' ? xdr.ContractDataDurability.temporary : xdr.ContractDataDurability.persistent,
    }),
  );
}

type Instance = { wasmHash: string; storage: xdr.ScMapEntry[] } | { reason: string };

async function readInstance(client: LedgerEntryReader, id: string): Promise<Instance> {
  let data: xdr.LedgerEntryData | undefined;
  try {
    data = (await client.getLedgerEntries(new Contract(id).getFootprint())).entries[0]?.val;
  } catch (err) {
    return { reason: `could not read contract ${id}: ${describeError(err)}` };
  }
  if (!data || !xdr.isUnionVariant(data, 'contractData')) return { reason: `contract ${id} has no instance on chain` };
  const val = data.contractData.val;
  if (!xdr.isUnionVariant(val, 'scvContractInstance')) return { reason: `contract ${id} instance is malformed` };
  const { executable, storage } = val.instance;
  if (!xdr.isUnionVariant(executable, 'contractExecutableWasm')) {
    return { reason: `contract ${id} runs ${executable.type}, which is not traced` };
  }
  return { wasmHash: toHex(executable.wasmHash.toXDR()), storage: storage ?? [] };
}

async function applyProfile(
  client: LedgerEntryReader,
  profile: AdminProfile,
  adminId: string,
  sacId: string,
  storage: xdr.ScMapEntry[],
): Promise<SacAdmin> {
  const extra: Record<string, xdr.ScVal | undefined> = {};
  if (profile.extraKeys.length > 0) {
    let entries: { val: xdr.LedgerEntryData }[];
    try {
      ({ entries } = await client.getLedgerEntries(...profile.extraKeys.map((k) => contractDataKey(adminId, k.key, k.durability))));
    } catch (err) {
      return { kind: 'contract', id: adminId, reason: `could not read ${profile.name} storage: ${describeError(err)}` };
    }
    for (const k of profile.extraKeys) {
      const hit = entries.find((e) => xdr.isUnionVariant(e.val, 'contractData') && e.val.contractData.key.equals(k.key));
      extra[k.name] = hit && xdr.isUnionVariant(hit.val, 'contractData') ? hit.val.contractData.val : undefined;
    }
  }
  return traceAdmin(profile, { id: adminId, sacId, instance: storage, extra });
}

/** Resolves a contract that must authorise something: smart account, or untraced. */
export async function resolveContractHolder(
  client: LedgerEntryReader,
  id: string,
  opts: TraceOptions,
  depth = 0,
): Promise<Holder> {
  const inst = await readInstance(client, id);
  if ('reason' in inst) return { kind: 'contract', id, reason: inst.reason };
  const smart = await readSmartAccount(client, id, inst.wasmHash, inst.storage, opts.asOfLedger, opts.verifiers ?? VERIFIERS);
  if (isMismatch(smart)) {
    return { kind: 'contract', id, reason: `contract (wasm ${inst.wasmHash.slice(0, 12)}…) is not a recognised account: ${smart.mismatch}` };
  }
  if (depth < MAX_DEPTH) {
    for (const rule of smart.rules) {
      for (const s of rule.signers) {
        if (s.kind === 'delegated' && s.holder.kind === 'contract') {
          s.holder = await resolveContractHolder(client, s.holder.id, opts, depth + 1);
        }
      }
    }
  }
  return { kind: 'smart_account', id, smart };
}

export async function traceContractAdmin(
  client: LedgerEntryReader,
  adminId: string,
  sacId: string,
  opts: TraceOptions,
): Promise<SacAdmin> {
  const inst = await readInstance(client, adminId);
  if ('reason' in inst) return { kind: 'contract', id: adminId, reason: inst.reason };

  const profile = (opts.profiles ?? ADMIN_PROFILES)[inst.wasmHash];
  if (profile) {
    const traced = await applyProfile(client, profile, adminId, sacId, inst.storage);
    if (traced.kind === 'managed') {
      for (const route of traced.routes) {
        for (const [i, h] of route.holders.entries()) {
          if (h.kind === 'contract') route.holders[i] = await resolveContractHolder(client, h.id, opts, 1);
        }
      }
    }
    return traced;
  }

  const holder = await resolveContractHolder(client, adminId, opts);
  if (holder.kind === 'smart_account') return { kind: 'smart_account', id: adminId, smart: holder.smart };
  return {
    kind: 'contract',
    id: adminId,
    reason: `SAC admin is a contract (wasm ${inst.wasmHash.slice(0, 12)}…) with no known profile and not a recognised smart account; its rules are not traced`,
  };
}
