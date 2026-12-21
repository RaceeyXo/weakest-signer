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
/**
 * How each FiatTokenAdmin role is handed to a new holder, from the same
 * source: admin and owner use two-step transfers; the owner sets the other
 * roles (simple_role::set_role, owner-gated); the controller removes minters.
 */
const ROTATE = {
  admin: 'the admin calls transfer_admin(new_admin, expires_in_ledgers), then the new admin calls accept_admin()',
  pendingAdmin: 'the admin calls transfer_admin again with the post-quantum account, replacing the pending admin before it accepts',
  owner: 'the owner calls transfer_ownership(new_owner, expires_in_ledgers), then the new owner calls accept_ownership()',
  pendingOwner: 'the owner calls transfer_ownership again with the post-quantum account, replacing the pending owner before it accepts',
  blocklister: 'the owner calls update_blocklister(new_blocklister)',
  controller: 'the owner calls update_minter_asset_controller(new_controller)',
  minter: (m: string) => `the minter_asset_controller calls remove_minter(${m}), then configure_minter for a post-quantum minter if one is still needed`,
};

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
    const add = (caps: Capability[], via: string, holders: Holder[], rotate: string) => {
      for (const capability of caps) routes.push({ capability, via, holders, rotate });
    };
    const extra = (name: string) => {
      const v = state.extra[name];
      return v === undefined ? undefined : addressOf(v);
    };

    // The admin role reaches everything through upgrade, whatever MintAsset is.
    add(ALL_SAC_CAPS, 'role "admin" → upgrade (replaces the contract code)', [holderOf(admin)], ROTATE.admin);
    const pendingAdmin = extra('pendingAdmin');
    if (pendingAdmin) add(ALL_SAC_CAPS, 'pending admin → accept_admin → upgrade', [holderOf(pendingAdmin)], ROTATE.pendingAdmin);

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
      add(['freeze'], `${who} appoint blocklister → blocklist`, [holderOf(o)], o === owner ? ROTATE.owner : ROTATE.pendingOwner);
      // The owner can also appoint the pauser, so being paused does not stop it.
      add(['mint'], `${who} appoint minter_asset_controller → configure_minter`, [holderOf(o)], o === owner ? ROTATE.owner : ROTATE.pendingOwner);
    }

    const blocklister = roles.get('blocklister');
    if (blocklister) add(['freeze'], 'role "blocklister" → blocklist (set_authorized false)', [holderOf(blocklister)], ROTATE.blocklister);

    const controller = roles.get('minter_asset_controller');
    if (controller && mintOpen) {
      add(['mint'], `role "minter_asset_controller" → configure_minter (any minter, any allow asset)${pausedNote}`, [
        holderOf(controller),
        ...unpause,
      ], ROTATE.controller);
    }
    if (mintOpen) {
      for (const m of minters) {
        add(['mint'], `minter → swap_mint, burning its allow asset ${m.allowAsset} 1:1${pausedNote}`, [
          holderOf(m.minter),
          ...unpause,
        ], ROTATE.minter(m.minter));
      }
    }
    return routes;
  },
};

// ---- M0 MGUSD Minter Gateway --------------------------------------------------

/**
 * Role map read from m0-foundation/mgusd-minter-gateway `contracts/mintergateway`:
 *  - Admin (`require_admin`): `upgrade`, `transfer_sac_admin` (SAC set_admin),
 *    and appoints every other role. Reaches everything.
 *  - Minter (`require_role_holder`): `mint` → SAC mint, `burn` → SAC clawback.
 *    Both are `when_not_paused`.
 *  - ForcedTransferManager: `force_transfer` claws back from anyone and mints
 *    the same amount to anyone: clawback. Not pause-gated.
 *  - YieldRecipientManager: `set_yield_recipient` + `claim_yield` mint the
 *    accrued yield to a recipient it chooses: a bounded mint, pause-gated.
 *  - BlockOperator(a): `block_user` → SAC `set_authorized(false)`: freeze.
 *  - Pauser(a): any one pauser can `unpause`.
 * Every role but Admin acts on `SacToken` only.
 */
export const mgusdMinterGateway: AdminProfile = {
  name: 'M0 MGUSD Minter Gateway',
  source: 'm0-foundation/mgusd-minter-gateway@509bb0b contracts/mintergateway',
  extraKeys: [],
  routes(state) {
    const single = new Map<string, string>();
    const blockOps: string[] = [];
    const pausers: string[] = [];
    let paused = false;
    try {
      for (const { key, val } of state.instance) {
        const k = vecKey(key);
        if (!k) return { mismatch: `unexpected instance key ${describeKey(key)}` };
        if (k.args.length === 0 && ['Admin', 'SacToken', 'Minter', 'YieldRecipientManager', 'YieldRecipient', 'ForcedTransferManager'].includes(k.name)) {
          single.set(k.name, addressOf(val));
        } else if (k.args.length === 0 && k.name === 'YieldState') {
          continue;
        } else if (k.args.length === 0 && k.name === 'Paused') {
          paused = xdr.isUnionVariant(val, 'scvBool') ? val.value : true;
        } else if (k.args.length === 1 && k.name === 'BlockOperator') {
          blockOps.push(addressOf(k.args[0]!));
        } else if (k.args.length === 1 && k.name === 'Pauser') {
          pausers.push(addressOf(k.args[0]!));
        } else if (k.args.length === 1 && k.name === 'UnblockOperator') {
          continue; // can only unfreeze
        } else {
          return { mismatch: `unexpected instance key ${describeKey(key)}` };
        }
      }
    } catch (err) {
      return { mismatch: `could not parse storage: ${err instanceof Error ? err.message : String(err)}` };
    }

    const admin = single.get('Admin');
    const sacToken = single.get('SacToken');
    if (!admin || !sacToken) return { mismatch: 'Admin or SacToken missing from storage' };

    const routes: Route[] = [];
    const add = (caps: Capability[], via: string, holders: Holder[], rotate: string) => {
      for (const capability of caps) routes.push({ capability, via, holders, rotate });
    };
    // Every role is set by the Admin (require_admin); set_admin is one step, with no accept.
    const ROTATE_ADMIN = 'the Admin calls set_admin(new_admin): one step, no acceptance, so check the address first';
    add(ALL_SAC_CAPS, 'Admin → upgrade (replaces the contract code)', [holderOf(admin)], ROTATE_ADMIN);
    if (sacToken !== state.sacId) return routes;
    add(['change_sac_admin'], 'Admin → transfer_sac_admin', [holderOf(admin)], ROTATE_ADMIN);

    // Pause-gated routes: while paused, any one pauser must also sign.
    const gated = (caps: Capability[], via: string, holder: string, rotate: string) => {
      if (!paused) return add(caps, via, [holderOf(holder)], rotate);
      for (const p of pausers) add(caps, `${via} (paused: pauser unpauses)`, [holderOf(holder), holderOf(p)], rotate);
    };
    const minter = single.get('Minter');
    if (minter) {
      gated(['mint'], 'Minter → mint', minter, 'the Admin calls set_minter(new_minter)');
      gated(['clawback'], 'Minter → burn (SAC clawback)', minter, 'the Admin calls set_minter(new_minter)');
    }
    const yrm = single.get('YieldRecipientManager');
    if (yrm) {
      gated(['mint'], 'YieldRecipientManager → set_yield_recipient + claim_yield (mints accrued yield only)', yrm,
        'the Admin calls set_yield_recipient_manager(new_manager)');
    }
    const ftm = single.get('ForcedTransferManager');
    if (ftm) {
      add(['clawback'], 'ForcedTransferManager → force_transfer (clawback + re-mint to any address)', [holderOf(ftm)],
        'the Admin calls set_forced_transfer_manager(new_manager)');
    }
    for (const b of blockOps) {
      add(['freeze'], 'BlockOperator → block_user (set_authorized false)', [holderOf(b)],
        `the Admin calls remove_block_operator(${b}), then add_block_operator for a post-quantum operator if one is still needed`);
    }
    return routes;
  },
};

/** Profiles by wasm hash (hex). Add a hash only after reading the code it was built from. */
export const ADMIN_PROFILES: Record<string, AdminProfile> = {
  // Testnet USDC SAC admin CCELIKMY7RQ3BQERWSOQHLIVYC5E3UHLTLDYIO2NVS5XGFEXYER5UWSB (Dec 2026).
  // Its exported functions match the fiat-token-admin source above.
  aba81900bc82d24a6f5b66a6fee775bc51543f91dc89e824bd96ffcf3879dba1: fiatTokenAdmin,
  // Testnet TMGUSD SAC admin CCPGOJYZAJ4H5JW2WFN2C5O4SC6DBJB7QD4ACQ2A3GUMKFMYNXLMYJME (Dec 2026),
  // listed by M0 at docs.m0.org/resources/addresses/mgusd-platform. Storage keys match the source above.
  '59c75ad40be2e9fdffc34d168c0204244cb21ec0da04bc0c9a3a1732709c31dd': mgusdMinterGateway,
};

/** Applies a profile; anything that does not fit stays an untraced contract. */
export function traceAdmin(profile: AdminProfile, state: ContractState): SacAdmin {
  const r = profile.routes(state);
  if ('mismatch' in r) {
    return { kind: 'contract', id: state.id, reason: `SAC admin looks like ${profile.name} but ${r.mismatch}; not traced` };
  }
  return { kind: 'managed', id: state.id, profile: profile.name, source: profile.source, routes: r };
}
