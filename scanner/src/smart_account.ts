/**
 * Reads an OpenZeppelin stellar-accounts smart account (v0.8 storage layout,
 * unchanged in v0.9.0-rc.1) from ledger storage:
 *
 *   instance    NextId, Count, NextSignerId, NextPolicyId           (u32)
 *   persistent  ContextRuleData(id) → { name, context_type, valid_until, signer_ids, policy_ids }
 *               SignerData(id)      → { signer: Delegated(addr) | External(verifier, key), count }
 *               PolicyData(id)      → { policy: addr, count }
 *
 * The parsing is pure and exported for tests. Anything missing, extra or
 * malformed makes the whole account untraced: a partial rule set could hide
 * the one rule an attacker would use.
 */
import { fromHex, toHex } from './hex.js';
import { Address, Contract, StrKey, scValToNative, xdr } from '@stellar/stellar-sdk';
import { holderOf } from './profiles.js';
import { describeError, type LedgerEntryReader } from './sac.js';
import type { AccountSigner, ContextRule, RuleContext, SmartAccount, VerifierScheme } from './types.js';
import { VERIFIERS, type PinnedVerifier } from './verifiers.js';

/** More rule ids than this and we stop: the read would be incomplete. */
export const MAX_RULE_IDS = 64;

/** An Ed25519 key gets its G-address, so it matches the same key used as a classic signer. */
function keyId(hex: string, scheme: VerifierScheme | undefined): string {
  return scheme === 'ed25519' && hex.length === 64 ? StrKey.encodeEd25519PublicKey(fromHex(hex)) : hex;
}

type Mismatch = { mismatch: string };
const isMismatch = (x: unknown): x is Mismatch => typeof x === 'object' && x !== null && 'mismatch' in x;

const INSTANCE_U32_KEYS = new Set(['NextId', 'Count', 'NextSignerId', 'NextPolicyId']);

/** Is this instance storage shaped like an OZ smart account? */
export function smartAccountShape(instance: xdr.ScMapEntry[]): { nextId: number; count: number } | Mismatch {
  const found = new Map<string, number>();
  for (const { key, val } of instance) {
    if (xdr.isUnionVariant(key, 'scvSymbol') && String(key.value) === 'MIGRATING') continue;
    const vec = xdr.isUnionVariant(key, 'scvVec') ? (key.vec ?? []) : [];
    const name = vec.length === 1 && vec[0] && xdr.isUnionVariant(vec[0], 'scvSymbol') ? String(vec[0].value) : undefined;
    if (!name || !INSTANCE_U32_KEYS.has(name) || !xdr.isUnionVariant(val, 'scvU32')) {
      return { mismatch: 'instance storage is not the OpenZeppelin smart-account layout' };
    }
    found.set(name, val.value);
  }
  const nextId = found.get('NextId');
  const count = found.get('Count');
  if (nextId === undefined || count === undefined) return { mismatch: 'no context rules in instance storage' };
  return { nextId, count };
}

export interface RawRule {
  id: number;
  name: string;
  context: RuleContext;
  validUntil?: number;
  signerIds: number[];
  policyIds: number[];
}

function u32List(v: unknown): number[] | undefined {
  return Array.isArray(v) && v.every((n) => typeof n === 'number' && Number.isInteger(n)) ? (v as number[]) : undefined;
}

export function parseRuleEntry(id: number, val: xdr.ScVal): RawRule | Mismatch {
  try {
    const n = scValToNative(val) as Record<string, unknown>;
    const ct = n.context_type;
    let context: RuleContext;
    if (Array.isArray(ct) && ct[0] === 'Default' && ct.length === 1) context = { kind: 'default' };
    else if (Array.isArray(ct) && ct[0] === 'CallContract' && typeof ct[1] === 'string') context = { kind: 'call', contract: ct[1] };
    else if (Array.isArray(ct) && (ct[0] === 'CreateContract' || ct[0] === 'CreateContractExternalRef')) context = { kind: 'create' };
    else return { mismatch: `rule ${id} has an unknown context type` };

    const signerIds = u32List(n.signer_ids);
    const policyIds = u32List(n.policy_ids);
    if (!signerIds || !policyIds || typeof n.name !== 'string') return { mismatch: `rule ${id} is malformed` };
    const vu = n.valid_until;
    if (vu !== null && vu !== undefined && typeof vu !== 'number') return { mismatch: `rule ${id} has a malformed expiry` };
    return { id, name: n.name, context, signerIds, policyIds, ...(typeof vu === 'number' ? { validUntil: vu } : {}) };
  } catch (err) {
    return { mismatch: `rule ${id}: ${describeError(err)}` };
  }
}

export type RawSigner = { kind: 'delegated'; address: string } | { kind: 'external'; verifier: string; key?: string };

export function parseSignerEntry(id: number, val: xdr.ScVal): RawSigner | Mismatch {
  try {
    const s = (scValToNative(val) as { signer?: unknown }).signer;
    if (Array.isArray(s) && s[0] === 'Delegated' && typeof s[1] === 'string') return { kind: 'delegated', address: s[1] };
    if (Array.isArray(s) && s[0] === 'External' && typeof s[1] === 'string') {
      return { kind: 'external', verifier: s[1], ...(s[2] instanceof Uint8Array ? { key: toHex(s[2]) } : {}) };
    }
    return { mismatch: `signer ${id} is malformed` };
  } catch (err) {
    return { mismatch: `signer ${id}: ${describeError(err)}` };
  }
}

export function parsePolicyEntry(id: number, val: xdr.ScVal): string | Mismatch {
  try {
    const p = (scValToNative(val) as { policy?: unknown }).policy;
    return typeof p === 'string' ? p : { mismatch: `policy ${id} is malformed` };
  } catch (err) {
    return { mismatch: `policy ${id}: ${describeError(err)}` };
  }
}

const keyed = (name: string, id: number) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), xdr.ScVal.scvU32(id)]);

function persistentKey(contractId: string, key: xdr.ScVal): xdr.LedgerKey {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key,
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
}

/** Reads persistent entries of one contract, returned in the order asked (undefined = absent). */
async function readMany(client: LedgerEntryReader, contractId: string, keys: xdr.ScVal[]): Promise<(xdr.ScVal | undefined)[]> {
  if (keys.length === 0) return [];
  const { entries } = await client.getLedgerEntries(...keys.map((k) => persistentKey(contractId, k)));
  return keys.map((k) => {
    const hit = entries.find((e) => xdr.isUnionVariant(e.val, 'contractData') && e.val.contractData.key.equals(k));
    return hit && xdr.isUnionVariant(hit.val, 'contractData') ? hit.val.contractData.val : undefined;
  });
}

async function wasmHashes(client: LedgerEntryReader, ids: string[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  if (ids.length === 0) return out;
  const { entries } = await client.getLedgerEntries(...ids.map((id) => new Contract(id).getFootprint()));
  for (const e of entries) {
    if (!xdr.isUnionVariant(e.val, 'contractData')) continue;
    const v = e.val.contractData.val;
    if (!xdr.isUnionVariant(v, 'scvContractInstance') || !xdr.isUnionVariant(v.instance.executable, 'contractExecutableWasm')) continue;
    const id = Address.fromScAddress(e.val.contractData.contract).toString();
    out.set(id, toHex(v.instance.executable.wasmHash.toXDR()));
  }
  return out;
}

/**
 * Reads the rules of a contract whose instance storage looks like an OZ smart
 * account. Returns a reason instead when it is not one or the read is incomplete.
 */
export async function readSmartAccount(
  client: LedgerEntryReader,
  id: string,
  wasmHash: string,
  instance: xdr.ScMapEntry[],
  asOfLedger: number,
  verifiers: Record<string, PinnedVerifier> = VERIFIERS,
): Promise<SmartAccount | Mismatch> {
  const shape = smartAccountShape(instance);
  if (isMismatch(shape)) return shape;
  if (shape.nextId > MAX_RULE_IDS) return { mismatch: `${shape.nextId} rule ids, more than the ${MAX_RULE_IDS} we read` };

  try {
    const ruleVals = await readMany(client, id, Array.from({ length: shape.nextId }, (_, i) => keyed('ContextRuleData', i)));
    const raw: RawRule[] = [];
    for (const [i, v] of ruleVals.entries()) {
      if (v === undefined) continue; // removed rule
      const r = parseRuleEntry(i, v);
      if (isMismatch(r)) return r;
      raw.push(r);
    }
    if (raw.length !== shape.count) return { mismatch: `found ${raw.length} context rules, the account counts ${shape.count}` };

    const signerIds = [...new Set(raw.flatMap((r) => r.signerIds))];
    const policyIds = [...new Set(raw.flatMap((r) => r.policyIds))];
    const signerVals = await readMany(client, id, signerIds.map((s) => keyed('SignerData', s)));
    const policyVals = await readMany(client, id, policyIds.map((p) => keyed('PolicyData', p)));

    const signers = new Map<number, RawSigner>();
    for (const [i, sid] of signerIds.entries()) {
      const v = signerVals[i];
      if (v === undefined) return { mismatch: `signer ${sid} is missing` };
      const s = parseSignerEntry(sid, v);
      if (isMismatch(s)) return s;
      signers.set(sid, s);
    }
    const policies = new Map<number, string>();
    for (const [i, pid] of policyIds.entries()) {
      const v = policyVals[i];
      if (v === undefined) return { mismatch: `policy ${pid} is missing` };
      const p = parsePolicyEntry(pid, v);
      if (isMismatch(p)) return p;
      policies.set(pid, p);
    }

    const verifierIds = [...new Set([...signers.values()].flatMap((s) => (s.kind === 'external' ? [s.verifier] : [])))];
    const hashes = await wasmHashes(client, verifierIds);

    const toSigner = (s: RawSigner): AccountSigner => {
      if (s.kind === 'delegated') return { kind: 'delegated', holder: holderOf(s.address) };
      const hash = hashes.get(s.verifier);
      const pinned = hash ? verifiers[hash] : undefined;
      return { kind: 'external', verifier: s.verifier, ...(s.key ? { key: keyId(s.key, pinned?.scheme) } : {}), ...(hash ? { wasmHash: hash } : {}), ...(pinned ? { scheme: pinned.scheme } : {}) };
    };
    const rules: ContextRule[] = raw.map((r) => ({
      id: r.id,
      name: r.name,
      context: r.context,
      ...(r.validUntil !== undefined ? { validUntil: r.validUntil } : {}),
      signers: r.signerIds.map((s) => toSigner(signers.get(s)!)),
      policies: r.policyIds.map((p) => policies.get(p)!),
    }));
    return { id, wasmHash, asOfLedger, rules };
  } catch (err) {
    return { mismatch: `could not read the smart account: ${describeError(err)}` };
  }
}

export { isMismatch };
