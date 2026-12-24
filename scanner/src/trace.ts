/**
 * Traces a SAC admin that is a contract. A contract is matched, in order, to
 *  1. an admin-contract profile pinned by wasm hash (src/profiles.ts), or
 *  2. the OpenZeppelin smart-account storage layout (src/smart_account.ts).
 * Contracts that hold roles, or sign as Delegated signers, are matched to a
 * holder profile (src/layerzero.ts) or the same smart-account layout, a few
 * levels deep. Anything unrecognised or unreadable stays an
 * untraced contract, which the analysis reports as UNKNOWN.
 */
import { toHex } from './hex.js';
import { Address, Contract, xdr } from '@stellar/stellar-sdk';
import { HOLDER_PROFILES, type HolderProfile } from './layerzero.js';
import { ADMIN_PROFILES, traceAdmin } from './profiles.js';
import { describeError, type LedgerEntryReader } from './sac.js';
import { isMismatch, readSmartAccount } from './smart_account.js';
import { ALL_SAC_CAPS, type AdminProfile, type ContractState } from './storage.js';
import type { Holder, SacAdmin } from './types.js';
import { VERIFIERS, type PinnedVerifier } from './verifiers.js';

const MAX_DEPTH = 2;

export interface TraceOptions {
  profiles?: Record<string, AdminProfile>;
  holderProfiles?: Record<string, HolderProfile>;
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

/** Reads allowed for one contract: role lists need a few, each chain of admin roles one or two more. */
const MAX_READS = 12;
/** The RPC refuses more keys than this in one call. */
const KEYS_PER_CALL = 200;

/** Reads the keys a profile asks for, until it asks for nothing new. */
async function readExtra(
  client: LedgerEntryReader,
  profile: Pick<AdminProfile, 'name' | 'extraKeys' | 'moreKeys'>,
  base: Omit<ContractState, 'extra'>,
): Promise<ContractState | { reason: string }> {
  const state: ContractState = { ...base, extra: {} };
  try {
    let keys = [...profile.extraKeys, ...(profile.moreKeys?.(state) ?? [])];
    for (let read = 0; keys.length > 0; read++) {
      if (read >= MAX_READS) return { reason: `${profile.name} storage needs too many reads` };
      for (let i = 0; i < keys.length; i += KEYS_PER_CALL) {
        const part = keys.slice(i, i + KEYS_PER_CALL);
        const { entries } = await client.getLedgerEntries(...part.map((k) => contractDataKey(base.id, k.key, k.durability)));
        for (const k of part) {
          const hit = entries.find((e) => xdr.isUnionVariant(e.val, 'contractData') && e.val.contractData.key.equals(k.key));
          state.extra[k.name] = hit && xdr.isUnionVariant(hit.val, 'contractData') ? hit.val.contractData.val : undefined;
        }
      }
      keys = profile.moreKeys?.(state) ?? [];
    }
    return state;
  } catch (err) {
    return { reason: `could not read ${profile.name} storage: ${describeError(err)}` };
  }
}

/** Resolves a contract that must authorise something: a known role holder, a smart account, or untraced. */
export async function resolveContractHolder(
  client: LedgerEntryReader,
  id: string,
  opts: TraceOptions,
  depth = 0,
): Promise<Holder> {
  const inst = await readInstance(client, id);
  if ('reason' in inst) return { kind: 'contract', id, reason: inst.reason };

  const profile = (opts.holderProfiles ?? HOLDER_PROFILES)[inst.wasmHash];
  if (profile) {
    const state = await readExtra(client, profile, { id, sacId: '', instance: inst.storage });
    if ('reason' in state) return { kind: 'contract', id, reason: state.reason };
    const holder = profile.holder(state);
    if ('mismatch' in holder) return { kind: 'contract', id, reason: `contract looks like ${profile.name} but ${holder.mismatch}; not traced` };
    if (holder.kind === 'controlled' && depth < MAX_DEPTH) await resolveAll(client, holder.ways, opts, depth + 1);
    return holder;
  }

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

/** Replaces every contract holder in `lists` with what it resolves to, reading each contract once. */
async function resolveAll(client: LedgerEntryReader, lists: { holders: Holder[] }[], opts: TraceOptions, depth: number): Promise<void> {
  const done = new Map<string, Holder>();
  for (const { holders } of lists) {
    for (const [i, h] of holders.entries()) {
      if (h.kind !== 'contract') continue;
      const resolved = done.get(h.id) ?? (await resolveContractHolder(client, h.id, opts, depth));
      done.set(h.id, resolved);
      holders[i] = resolved;
    }
  }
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
    const state = await readExtra(client, profile, { id: adminId, sacId, instance: inst.storage });
    if ('reason' in state) return { kind: 'contract', id: adminId, reason: state.reason };
    const traced = traceAdmin(profile, state);
    if (traced.kind === 'managed') await resolveAll(client, traced.routes, opts, 1);
    return traced;
  }

  const holder = await resolveContractHolder(client, adminId, opts);
  if (holder.kind === 'smart_account') return { kind: 'smart_account', id: adminId, smart: holder.smart };
  if (holder.kind === 'multisig' || holder.kind === 'controlled') {
    // A known role holder that is itself the SAC admin.
    const routes = ALL_SAC_CAPS.map((capability) => ({ capability, via: 'SAC admin', holders: [holder] }));
    return { kind: 'managed', id: adminId, profile: holder.profile, source: holder.source, routes };
  }
  return {
    kind: 'contract',
    id: adminId,
    reason: `SAC admin is a contract (wasm ${inst.wasmHash.slice(0, 12)}…) with no known profile and not a recognised smart account; its rules are not traced`,
  };
}
