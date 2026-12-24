/**
 * Paxos's token admin, which holds PYUSD's SAC admin on mainnet.
 *
 * Role map read from paxosglobal/stellar-paxos-token-contracts
 * `contracts/token_admin` and the OpenZeppelin access-control v0.4.1 it uses:
 *  - Admin (`only_admin`): `upgrade`, `set_admin`, and grants any role.
 *  - SC_MGR: `add_supply_controller` with any limit and any recipient, so it
 *    mints without limit. SUP_CTRLR: `mint`, within its limit and recipients.
 *  - TRUSTLINE: `set_authorized`. CLAWBACK: `clawback`.
 *  - mint, set_authorized, clawback and add_supply_controller are
 *    `when_not_paused`; any one PAUSER can `unpause`. upgrade and set_admin
 *    are not gated.
 * Every role but Admin acts on `Sac` only.
 */
import { xdr } from '@stellar/stellar-sdk';
import { flag, namedInstance, roleHolders, roleKeys, type MemberKey } from './roles.js';
import { ALL_SAC_CAPS, addressOf, describeKey, describeProblem, holderOf, symbolVec, type AdminProfile } from './storage.js';
import type { Capability, Route } from './types.js';

const member: MemberKey = (role, index) =>
  xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('RoleAccounts'),
    xdr.ScVal.scvMap([
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('index'), val: xdr.ScVal.scvU32(index) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('role'), val: xdr.ScVal.scvSymbol(role) }),
    ]),
  ]);

const ROLES: { role: string; capability: Capability; call: string }[] = [
  { role: 'SC_MGR', capability: 'mint', call: 'add_supply_controller (any limit) → mint' },
  { role: 'SUP_CTRLR', capability: 'mint', call: 'mint (within its limit and allowed recipients)' },
  { role: 'TRUSTLINE', capability: 'freeze', call: 'set_authorized' },
  { role: 'CLAWBACK', capability: 'clawback', call: 'clawback' },
];
const PAUSER = 'PAUSER';
const KEYS = new Set(['Admin', 'Sac', 'Paused']);

const ROTATE_ADMIN = 'the admin calls transfer_admin_role(new_admin, live_until_ledger), then the new admin calls accept_admin_transfer()';
const ROTATE_PENDING = 'the admin calls transfer_admin_role again with the post-quantum account, replacing the pending admin before it accepts';
/** Supply controllers also carry a limit, so they are swapped with their own calls. */
const rotateRole = (address: string, role: string) =>
  role === 'SUP_CTRLR'
    ? `the SC_MGR calls add_supply_controller for the new holder, then remove_supply_controller(manager, ${address})`
    : `the admin calls grant_role(admin, new_holder, "${role}"), then revoke_role(admin, ${address}, "${role}")`;

export const paxosTokenAdmin: AdminProfile = {
  name: 'Paxos token admin',
  source: 'paxosglobal/stellar-paxos-token-contracts@8b9e8f9 contracts/token_admin',
  extraKeys: [{ name: 'pendingAdmin', key: symbolVec('PendingAdmin'), durability: 'temporary' }],
  moreKeys: (state) => roleKeys(state, [...ROLES.map((r) => r.role), PAUSER], member),
  routes(state) {
    try {
      const instance = namedInstance(state.instance, KEYS, describeKey);
      const admin = instance.get('Admin');
      const sac = instance.get('Sac');
      if (!sac) return { mismatch: 'Sac is missing from storage' };

      const routes: Route[] = [];
      const all = (via: string, address: string, rotate: string) => {
        for (const capability of ALL_SAC_CAPS) routes.push({ capability, via, holders: [holderOf(address)], rotate });
      };
      // The admin can be renounced; then nobody can upgrade.
      if (admin) all('Admin → upgrade (replaces the contract code)', addressOf(admin), ROTATE_ADMIN);
      const pending = state.extra.pendingAdmin;
      if (pending) all('pending admin → accept_admin_transfer → upgrade', addressOf(pending), ROTATE_PENDING);
      if (addressOf(sac) !== state.sacId) return routes;

      const pausers = flag(instance.get('Paused')) ? roleHolders(state, PAUSER) : undefined;
      for (const { role, capability, call } of ROLES) {
        for (const h of roleHolders(state, role)) {
          const route = { capability, via: `${h.via} → ${call}`, rotate: rotateRole(h.address, h.role) };
          if (!pausers) routes.push({ ...route, holders: [holderOf(h.address)] });
          // Paused: a pauser has to unpause first.
          else for (const p of pausers) routes.push({ ...route, via: `${route.via} (paused: ${p.via} unpauses)`, holders: [holderOf(h.address), holderOf(p.address)] });
        }
      }
      return routes;
    } catch (err) {
      return { mismatch: describeProblem(err) };
    }
  },
};
