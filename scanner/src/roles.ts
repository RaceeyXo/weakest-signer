/**
 * Role lists kept in persistent storage as a count plus one entry per member.
 * OpenZeppelin's AccessControl and LayerZero's RBAC both work this way:
 *
 *   RoleAccountsCount(role) → u32
 *   <member key>(role, i)   → Address, for i below the count
 *   RoleAdmin(role)         → the role whose members may grant this one
 *
 * An entry that must exist but does not is an error, never an empty role: a
 * member we failed to read could be the weakest signer.
 */
import { xdr } from '@stellar/stellar-sdk';
import { addressOf, symbolOf, symbolVec, vecKey, type ContractState, type ExtraKey } from './storage.js';

/** Members read per role, and roles followed; far above any real contract we have seen. */
const MAX_MEMBERS = 50;
const MAX_ROLES = 20;

/** How a library stores the i-th member of a role. */
export type MemberKey = (role: string, index: number) => xdr.ScVal;

const names = {
  count: (role: string) => `count ${role}`,
  admin: (role: string) => `admin ${role}`,
  member: (role: string, i: number) => `member ${role} ${i}`,
};

function countOf(state: ContractState, role: string): number {
  const v = state.extra[names.count(role)];
  if (v === undefined) return 0; // what both libraries read when the entry is absent
  if (!xdr.isUnionVariant(v, 'scvU32')) throw new Error(`the member count of role "${role}" is not a number`);
  if (v.value > MAX_MEMBERS) throw new Error(`role "${role}" has ${v.value} members, more than the ${MAX_MEMBERS} read`);
  return v.value;
}

function adminOf(state: ContractState, role: string): string | undefined {
  const v = state.extra[names.admin(role)];
  if (v === undefined) return undefined;
  const admin = symbolOf(v);
  if (admin === undefined) throw new Error(`the admin role of "${role}" is not a symbol`);
  return admin;
}

/** The keys still to read to know who holds `roles`, and who may grant them. */
export function roleKeys(state: ContractState, roles: string[], member: MemberKey): ExtraKey[] {
  const wanted: ExtraKey[] = [];
  const want = (name: string, key: xdr.ScVal) => {
    if (!(name in state.extra)) wanted.push({ name, key, durability: 'persistent' });
  };
  const queue = [...roles];
  const seen = new Set<string>();
  for (let role = queue.shift(); role !== undefined; role = queue.shift()) {
    if (seen.has(role)) continue;
    seen.add(role);
    if (seen.size > MAX_ROLES) throw new Error(`more than ${MAX_ROLES} roles to follow`);
    want(names.count(role), symbolVec('RoleAccountsCount', role));
    want(names.admin(role), symbolVec('RoleAdmin', role));
    for (let i = 0; i < countOf(state, role); i++) want(names.member(role, i), member(role, i));
    const admin = adminOf(state, role);
    if (admin !== undefined) queue.push(admin);
  }
  return wanted;
}

export interface RoleHolder {
  address: string;
  /** e.g. `role "MINTER_ROLE"`, or `role "HELPERS" → grant "MINTER_ROLE"`. */
  via: string;
  /** The role this holder has. */
  role: string;
}

/** Everyone who holds `role` or can grant it to themselves through its chain of admin roles. */
export function roleHolders(state: ContractState, role: string): RoleHolder[] {
  const out: RoleHolder[] = [];
  const seen = new Set<string>();
  let via = '';
  for (let r: string | undefined = role; r !== undefined && !seen.has(r); r = adminOf(state, r)) {
    seen.add(r);
    if (!(names.count(r) in state.extra) || !(names.admin(r) in state.extra)) throw new Error(`role "${r}" was not read`);
    const n = countOf(state, r);
    for (let i = 0; i < n; i++) {
      const v = state.extra[names.member(r, i)];
      if (v === undefined) throw new Error(`member ${i} of role "${r}" is missing`);
      out.push({ address: addressOf(v), via: `role "${r}"${via}`, role: r });
    }
    via = ` → grant "${r}"${via}`;
  }
  return out;
}

/**
 * Reads instance storage whose keys are all plain names, refusing any name the
 * source does not have.
 */
export function namedInstance(instance: xdr.ScMapEntry[], allowed: ReadonlySet<string>, describe: (key: xdr.ScVal) => string): Map<string, xdr.ScVal> {
  const out = new Map<string, xdr.ScVal>();
  for (const { key, val } of instance) {
    const k = vecKey(key);
    if (!k || k.args.length > 0 || !allowed.has(k.name)) throw new Error(`unexpected instance key ${describe(key)}`);
    out.set(k.name, val);
  }
  return out;
}

/** A flag that is stored as true, or as anything we do not understand. */
export function flag(v: xdr.ScVal | undefined): boolean {
  return v !== undefined && !(xdr.isUnionVariant(v, 'scvBool') && v.value === false);
}
