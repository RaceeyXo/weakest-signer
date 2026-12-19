/**
 * Admin-contract profiles: for a contract whose wasm hash we recognise, turn
 * its storage into the routes by which role holders reach SAC capabilities.
 *
 * Pure (no network) and keyed by wasm hash only, never by name. A profile
 * also lists every storage key the code can write; a contract holding any
 * other key does not match the source we read, so it is left untraced.
 */
import { Address, scValToNative, xdr } from '@stellar/stellar-sdk';
import type { Capability, Holder, Route, SacAdmin } from './types.js';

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
  /** Values of the profile's extra keys; undefined means no such entry. */
  extra: Record<string, xdr.ScVal | undefined>;
}

export interface AdminProfile {
  name: string;
  /** Where the role map comes from, pinned to a commit. */
  source: string;
  extraKeys: ExtraKey[];
  /** Routes, or a reason the storage does not fit the profile. */
  routes(state: ContractState): Route[] | { mismatch: string };
}

// ---- reading Soroban contracttype keys --------------------------------------

function symbolOf(v: xdr.ScVal | undefined): string | undefined {
  return v !== undefined && xdr.isUnionVariant(v, 'scvSymbol') ? String(v.value) : undefined;
}

/** `enum Key { Name }` → Vec[Symbol(Name)]; `Name(a)` → Vec[Symbol(Name), a]. */
function vecKey(key: xdr.ScVal): { name: string; args: xdr.ScVal[] } | undefined {
  if (!xdr.isUnionVariant(key, 'scvVec')) return undefined;
  const vec = key.vec ?? [];
  const name = symbolOf(vec[0]);
  return name === undefined ? undefined : { name, args: vec.slice(1) };
}

/** `struct RoleKey { role: Symbol }` → Map{ Symbol(role): Symbol(x) }. */
function roleKey(key: xdr.ScVal): string | undefined {
  if (!xdr.isUnionVariant(key, 'scvMap')) return undefined;
  const map = key.map ?? [];
  const only = map[0];
  if (map.length !== 1 || !only || symbolOf(only.key) !== 'role') return undefined;
  return symbolOf(only.val);
}

function describeKey(key: xdr.ScVal): string {
  try {
    return JSON.stringify(scValToNative(key), (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));
  } catch {
    return key.type;
  }
}

function addressOf(v: xdr.ScVal): string {
  return Address.fromScVal(v).toString();
}

export function holderOf(address: string): Holder {
  return address.startsWith('G') ? { kind: 'account', id: address } : { kind: 'contract', id: address };
}

export function symbolVec(...names: string[]): xdr.ScVal {
  return xdr.ScVal.scvVec(names.map((n) => xdr.ScVal.scvSymbol(n)));
}

// ---- Circle FiatTokenAdmin ----------------------------------------------------

const ALL_SAC_CAPS: Capability[] = ['mint', 'freeze', 'clawback', 'change_sac_admin'];
const FIAT_TOKEN_ADMIN_ROLES = new Set(['admin', 'pauser', 'blocklister', 'minter_asset_controller']);

/**
 * Role map read from circlefin/stablecoin-xlm `soroban/contracts/fiat-token-admin`:
 *  - `upgrade` requires the admin role (UpgradeableInternal::_require_auth →
 *    enforce_admin_auth). New code can do anything the SAC admin can.
 *  - `transfer_admin` is admin-only; a pending admin (temporary storage) can
 *    `accept_admin`. Same for owner / PendingOwner.
 *  - the owner sets the pauser, blocklister and minter_asset_controller
 *    (`simple_role::set_role` is `#[only_owner]`).
 *  - `configure_minter` (minter_asset_controller) registers any minter with any
 *    allow asset except the mint asset, so it can mint without limit.
 *  - `swap_mint` lets a registered minter mint by burning its allow asset 1:1.
 *  - `blocklist` (blocklister) calls `set_authorized(addr, false)`: freeze.
 *  - `configure_minter` and `swap_mint` are `#[when_not_paused]`.
 * Owner, blocklister, controller and minters act on `MintAsset` only.
 */
export const fiatTokenAdmin: AdminProfile = {
  name: 'Circle FiatTokenAdmin',
  source: 'circlefin/stablecoin-xlm@51816c7 soroban/contracts/fiat-token-admin',
  extraKeys: [
    { name: 'pendingAdmin', key: symbolVec('PendingAdmin'), durability: 'temporary' },
    { name: 'pendingOwner', key: symbolVec('PendingOwner'), durability: 'temporary' },
  ],
  routes(state) {
    const roles = new Map<string, string>();
    const minters: { minter: string; allowAsset: string }[] = [];
    let owner: string | undefined;
    let mintAsset: string | undefined;
    let paused = false;

    try {
      for (const { key, val } of state.instance) {
        const role = roleKey(key);
        if (role !== undefined) {
          if (!FIAT_TOKEN_ADMIN_ROLES.has(role)) return { mismatch: `unexpected role "${role}"` };
          roles.set(role, addressOf(val));
          continue;
        }
        if (symbolOf(key) === 'MIGRATING') continue; // OpenZeppelin upgradeable flag
        const k = vecKey(key);
        if (k?.name === 'Owner' && k.args.length === 0) owner = addressOf(val);
        else if (k?.name === 'MintAsset' && k.args.length === 0) mintAsset = addressOf(val);
        else if (k?.name === 'Paused' && k.args.length === 0) paused = xdr.isUnionVariant(val, 'scvBool') ? val.value : true;
        else if (k?.name === 'Minters' && k.args.length === 1) minters.push({ minter: addressOf(k.args[0]!), allowAsset: addressOf(val) });
        else return { mismatch: `unexpected instance key ${describeKey(key)}` };
      }
    } catch (err) {
      return { mismatch: `could not parse storage: ${err instanceof Error ? err.message : String(err)}` };
    }

    const admin = roles.get('admin');
    if (!admin || !owner || !mintAsset) return { mismatch: 'admin, owner or mint asset missing from storage' };

    const routes: Route[] = [];
    const add = (caps: Capability[], via: string, holders: Holder[]) => {
      for (const capability of caps) routes.push({ capability, via, holders });
    };
    const extra = (name: string) => {
      const v = state.extra[name];
      return v === undefined ? undefined : addressOf(v);
    };

    // The admin role reaches everything through upgrade, whatever MintAsset is.
    add(ALL_SAC_CAPS, 'role "admin" → upgrade (replaces the contract code)', [holderOf(admin)]);
    const pendingAdmin = extra('pendingAdmin');
    if (pendingAdmin) add(ALL_SAC_CAPS, 'pending admin → accept_admin → upgrade', [holderOf(pendingAdmin)]);

    // The other roles only act on MintAsset. If that is not the SAC being
    // scanned, they cannot touch it.
    if (mintAsset !== state.sacId) return routes;

    const pauser = roles.get('pauser');
    // While paused, configure_minter and swap_mint also need the pauser.
    const unpause: Holder[] = paused ? (pauser ? [holderOf(pauser)] : []) : [];
    const pausedNote = paused ? ' (paused: needs the pauser to unpause)' : '';
    // Paused with no pauser set: nobody can unpause, so those routes are shut.
    const mintOpen = !paused || pauser !== undefined;

    const ownerHolders = [owner, extra('pendingOwner')].filter((o): o is string => o !== undefined);
    for (const o of ownerHolders) {
      const who = o === owner ? 'owner' : 'pending owner → accept_ownership →';
      add(['freeze'], `${who} appoint blocklister → blocklist`, [holderOf(o)]);
      // The owner can also appoint the pauser, so being paused does not stop it.
      add(['mint'], `${who} appoint minter_asset_controller → configure_minter`, [holderOf(o)]);
    }

    const blocklister = roles.get('blocklister');
    if (blocklister) add(['freeze'], 'role "blocklister" → blocklist (set_authorized false)', [holderOf(blocklister)]);

    const controller = roles.get('minter_asset_controller');
    if (controller && mintOpen) {
      add(['mint'], `role "minter_asset_controller" → configure_minter (any minter, any allow asset)${pausedNote}`, [
        holderOf(controller),
        ...unpause,
      ]);
    }
    if (mintOpen) {
      for (const m of minters) {
        add(['mint'], `minter → swap_mint, burning its allow asset ${m.allowAsset} 1:1${pausedNote}`, [
          holderOf(m.minter),
          ...unpause,
        ]);
      }
    }
    return routes;
  },
};

/** Profiles by wasm hash (hex). Add a hash only after reading the code it was built from. */
export const ADMIN_PROFILES: Record<string, AdminProfile> = {
  // Testnet USDC SAC admin CCELIKMY7RQ3BQERWSOQHLIVYC5E3UHLTLDYIO2NVS5XGFEXYER5UWSB (Dec 2026).
  // Its exported functions match the fiat-token-admin source above.
  aba81900bc82d24a6f5b66a6fee775bc51543f91dc89e824bd96ffcf3879dba1: fiatTokenAdmin,
};

/** Applies a profile; anything that does not fit stays an untraced contract. */
export function traceAdmin(profile: AdminProfile, state: ContractState): SacAdmin {
  const r = profile.routes(state);
  if ('mismatch' in r) {
    return { kind: 'contract', id: state.id, reason: `SAC admin looks like ${profile.name} but ${r.mismatch}; not traced` };
  }
  return { kind: 'managed', id: state.id, profile: profile.name, source: profile.source, routes: r };
}
