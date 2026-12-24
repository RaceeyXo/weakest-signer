/**
 * Shared by the admin-contract profiles: the shape of a profile, and readers
 * for the storage keys that Soroban contracts write. Pure, no network.
 */
import { Address, scValToNative, xdr } from '@stellar/stellar-sdk';
import type { Capability, Holder, Route } from './types.js';

export interface ExtraKey {
  /** Name the profile reads the value back by. */
  name: string;
  key: xdr.ScVal;
  durability: 'temporary' | 'persistent';
}

export interface ContractState {
  /** The admin contract. */
  id: string;
  /** The SAC it administers (the one being scanned). */
  sacId: string;
  instance: xdr.ScMapEntry[];
  /** Values of the profile's extra keys, by name; undefined means no such entry, a missing name means not read. */
  extra: Record<string, xdr.ScVal | undefined>;
}

export interface AdminProfile {
  name: string;
  /** Where the role map comes from, pinned to a commit. */
  source: string;
  extraKeys: ExtraKey[];
  /**
   * Keys that depend on what was already read (role members are listed by a
   * count). Called again after each read until it asks for nothing new.
   */
  moreKeys?(state: ContractState): ExtraKey[];
  /** Routes, or a reason the storage does not fit the profile. */
  routes(state: ContractState): Route[] | { mismatch: string };
}

// ---- reading Soroban contracttype keys --------------------------------------

export function symbolOf(v: xdr.ScVal | undefined): string | undefined {
  return v !== undefined && xdr.isUnionVariant(v, 'scvSymbol') ? String(v.value) : undefined;
}

/** `enum Key { Name }` → Vec[Symbol(Name)]; `Name(a)` → Vec[Symbol(Name), a]. */
export function vecKey(key: xdr.ScVal): { name: string; args: xdr.ScVal[] } | undefined {
  if (!xdr.isUnionVariant(key, 'scvVec')) return undefined;
  const vec = key.vec ?? [];
  const name = symbolOf(vec[0]);
  return name === undefined ? undefined : { name, args: vec.slice(1) };
}

/** `struct RoleKey { role: Symbol }` → Map{ Symbol(role): Symbol(x) }. */
export function roleKey(key: xdr.ScVal): string | undefined {
  if (!xdr.isUnionVariant(key, 'scvMap')) return undefined;
  const map = key.map ?? [];
  const only = map[0];
  if (map.length !== 1 || !only || symbolOf(only.key) !== 'role') return undefined;
  return symbolOf(only.val);
}

export function describeKey(key: xdr.ScVal): string {
  try {
    return JSON.stringify(scValToNative(key), (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));
  } catch {
    return key.type;
  }
}

export function addressOf(v: xdr.ScVal): string {
  return Address.fromScVal(v).toString();
}

export function holderOf(address: string): Holder {
  return address.startsWith('G') ? { kind: 'account', id: address } : { kind: 'contract', id: address };
}

export function symbolVec(...names: string[]): xdr.ScVal {
  return xdr.ScVal.scvVec(names.map((n) => xdr.ScVal.scvSymbol(n)));
}

export function describeProblem(err: unknown): string {
  return `could not parse storage: ${err instanceof Error ? err.message : String(err)}`;
}

/** Everything the SAC lets its admin do. */
export const ALL_SAC_CAPS: Capability[] = ['mint', 'freeze', 'clawback', 'change_sac_admin'];
