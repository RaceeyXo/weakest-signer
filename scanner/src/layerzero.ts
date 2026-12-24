/**
 * LayerZero's Stellar contracts, as used by USDT0, USDY, USTRY, CETES and
 * PYUSD on mainnet. Read from the Rust source LayerZero publishes on npm
 * (version 4.0.28 of the packages named below). checks/admin-bytecode runs the
 * deployed bytecode against the rules written here.
 */
import { scValToNative, xdr } from '@stellar/stellar-sdk';
import { toHex } from './hex.js';
import { flag, namedInstance, roleHolders, roleKeys, type MemberKey } from './roles.js';
import {
  ALL_SAC_CAPS,
  addressOf,
  describeKey,
  describeProblem,
  holderOf,
  symbolVec,
  type AdminProfile,
  type ContractState,
  type ExtraKey,
} from './storage.js';
import type { Capability, Holder, Route } from './types.js';

const member: MemberKey = (role, index) =>
  xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('RoleIndexToAccount'), xdr.ScVal.scvSymbol(role), xdr.ScVal.scvU32(index)]);

const UPGRADER = 'UPGRADER_ROLE';
const PENDING_OWNER: ExtraKey = { name: 'pendingOwner', key: symbolVec('PendingOwner'), durability: 'temporary' };
/** Keys of the shared ownable, upgradeable and TTL modules. */
const COMMON_KEYS = ['Owner', 'Migrating', 'Frozen', 'Instance', 'Persistent'];

/**
 * Who can replace the code of an ownable contract with roles: the owner
 * (`grant_role` accepts it for every role), a pending owner once it accepts,
 * and whoever holds or can grant UPGRADER_ROLE.
 */
function upgraders(state: ContractState, instance: Map<string, xdr.ScVal>): { via: string; address: string; rotate: string }[] {
  const out: { via: string; address: string; rotate: string }[] = [];
  const owner = instance.get('Owner');
  if (owner) out.push({ via: `owner → grant itself ${UPGRADER} → upgrade (replaces the contract code)`, address: addressOf(owner), rotate: ROTATE_OWNER });
  const pending = state.extra[PENDING_OWNER.name];
  if (pending) out.push({ via: 'pending owner → accept_ownership → upgrade', address: addressOf(pending), rotate: ROTATE_PENDING });
  for (const h of roleHolders(state, UPGRADER)) {
    out.push({ via: `${h.via} → upgrade (replaces the contract code)`, address: h.address, rotate: rotateRole(h.address, h.role) });
  }
  return out;
}

const ROTATE_OWNER = 'the owner calls begin_ownership_transfer(new_owner, ttl), then the new owner calls accept_ownership()';
const ROTATE_PENDING = 'the owner calls begin_ownership_transfer again with the post-quantum account, replacing the pending owner before it accepts';
const rotateRole = (address: string, role: string) =>
  `the owner calls grant_role(new_holder, "${role}", owner), then revoke_role(${address}, "${role}", owner)`;

/**
 * `@layerzerolabs/sac-manager-stellar-contracts`:
 *  - set_admin needs ADMIN_MANAGER_ROLE, mint MINTER_ROLE, set_authorized
 *    BLACKLISTER_ROLE, clawback CLAWBACK_ROLE, upgrade UPGRADER_ROLE;
 *  - a role is granted by the owner or by a member of its admin role.
 * The four SAC calls act on `SacToken` only.
 */
const SAC_ROLES: { role: string; capability: Capability; call: string }[] = [
  { role: 'ADMIN_MANAGER_ROLE', capability: 'change_sac_admin', call: 'set_admin' },
  { role: 'MINTER_ROLE', capability: 'mint', call: 'mint' },
  { role: 'BLACKLISTER_ROLE', capability: 'freeze', call: 'set_authorized' },
  { role: 'CLAWBACK_ROLE', capability: 'clawback', call: 'clawback' },
];
const MANAGER_KEYS = new Set([...COMMON_KEYS, 'SacToken']);

export const layerZeroSacManager: AdminProfile = {
  name: 'LayerZero SACManager',
  source: 'npm @layerzerolabs/sac-manager-stellar-contracts@4.0.28',
  extraKeys: [PENDING_OWNER],
  moreKeys: (state) => roleKeys(state, [UPGRADER, ...SAC_ROLES.map((r) => r.role)], member),
  routes(state) {
    try {
      const instance = namedInstance(state.instance, MANAGER_KEYS, describeKey);
      const token = instance.get('SacToken');
      if (!token) return { mismatch: 'SacToken is missing from storage' };
      const routes: Route[] = upgraders(state, instance).flatMap((u) =>
        ALL_SAC_CAPS.map((capability) => ({ capability, via: u.via, holders: [holderOf(u.address)], rotate: u.rotate })),
      );
      if (addressOf(token) !== state.sacId) return routes;
      for (const { role, capability, call } of SAC_ROLES) {
        for (const h of roleHolders(state, role)) {
          routes.push({ capability, via: `${h.via} → ${call}`, holders: [holderOf(h.address)], rotate: rotateRole(h.address, h.role) });
        }
      }
      return routes;
    } catch (err) {
      return { mismatch: describeProblem(err) };
    }
  },
};

/** A contract that holds a role, recognised by wasm hash and turned into who can act through it. */
export interface HolderProfile {
  name: string;
  source: string;
  extraKeys: ExtraKey[];
  moreKeys?(state: ContractState): ExtraKey[];
  holder(state: ContractState): Holder | { mismatch: string };
}

/**
 * `@layerzerolabs/oft-stellar-contracts`, a cross-chain bridge that mints the
 * token when a message arrives. Whoever can replace its code can use any role
 * it holds. It also mints on every message LayerZero's verifiers approve;
 * that verifier set is not traced, so a mint through a bridge is only ever
 * bounded from above.
 */
const BRIDGE_KEYS = new Set([
  ...COMMON_KEYS, 'DecimalsDiff', 'Token', 'Endpoint', 'OftType', 'MsgInspector', 'Paused', 'DefaultFeeBps', 'FeeDepositAddress',
]);

export const layerZeroBridge: HolderProfile = {
  name: 'LayerZero bridge',
  source: 'npm @layerzerolabs/oft-stellar-contracts@4.0.28',
  extraKeys: [PENDING_OWNER],
  moreKeys: (state) => roleKeys(state, [UPGRADER], member),
  holder(state) {
    try {
      const instance = namedInstance(state.instance, BRIDGE_KEYS, describeKey);
      if (!instance.has('Endpoint') || !instance.has('OftType')) return { mismatch: 'Endpoint or OftType is missing from storage' };
      return {
        kind: 'controlled',
        id: state.id,
        profile: layerZeroBridge.name,
        source: layerZeroBridge.source,
        ways: upgraders(state, instance).map((u) => ({ via: u.via, holders: [holderOf(u.address)] })),
        untraced: "the bridge also acts on messages approved by LayerZero's verifiers, which are not traced",
      };
    } catch (err) {
      return { mismatch: describeProblem(err) };
    }
  },
};

/**
 * OneSig, LayerZero's multisig: a call is authorised by `Threshold` different
 * signers, given as 20-byte Ethereum addresses, so the keys are secp256k1.
 * Its Stellar Rust source is not published, only the shared multisig module
 * and the client. The threshold was checked by running the deployed bytecode,
 * but a further way in cannot be ruled out, so its count is an upper bound.
 * With ExecutorRequired set another party takes part, and it is not traced.
 */
const ONESIG_KEYS = new Set(['ExecutorRequired', 'Frozen', 'Instance', 'Nonce', 'OneSigId', 'Persistent', 'Seed', 'Threshold']);

export const oneSig: HolderProfile = {
  name: 'LayerZero OneSig',
  source: 'npm @layerzerolabs/common-utils-stellar-contracts@4.0.28 (multisig module)',
  extraKeys: [{ name: 'signers', key: symbolVec('Signers'), durability: 'persistent' }],
  holder(state) {
    try {
      const instance = namedInstance(state.instance, ONESIG_KEYS, describeKey);
      if (flag(instance.get('ExecutorRequired'))) return { mismatch: 'it needs an executor, which is not traced' };
      const threshold = instance.get('Threshold');
      const list = state.extra.signers;
      if (!threshold || !xdr.isUnionVariant(threshold, 'scvU32') || !list || !xdr.isUnionVariant(list, 'scvVec')) {
        return { mismatch: 'the threshold or signers are missing from storage' };
      }
      const signers = (list.vec ?? []).map((s) => {
        if (!xdr.isUnionVariant(s, 'scvBytes')) throw new Error('a signer is not a byte string');
        return `0x${toHex(scValToNative(s) as Uint8Array)}`;
      });
      if (signers.some((s) => s.length !== 42) || new Set(signers).size !== signers.length) return { mismatch: 'the signer list is malformed' };
      if (threshold.value < 1 || threshold.value > signers.length) return { mismatch: `the threshold ${threshold.value} does not fit ${signers.length} signers` };
      return {
        kind: 'multisig',
        id: state.id,
        profile: oneSig.name,
        source: oneSig.source,
        threshold: threshold.value,
        signers: signers.map((key) => ({ key, kind: 'secp256k1' as const })),
        untraced: "OneSig's own Stellar source is not published, so another way in cannot be ruled out",
      };
    } catch (err) {
      return { mismatch: describeProblem(err) };
    }
  },
};

/** Role-holding contracts by wasm hash. Same rule as ADMIN_PROFILES: add a hash only after checking the code. */
export const HOLDER_PROFILES: Record<string, HolderProfile> = {
  // The bridges that mint each token on mainnet (Dec 2026).
  // USTRY: CCM66OMGJCCSALV6AAT7623LLQCZU6QXZZILYU3ANY7NVSO562GHFEP3, CETES: CCKPRO3P3Q6IZPVO4VVMBD7A5XXQHIALVTAS5VZ7D2D7V6VBJXRV5BC6
  '7978a6dbc1e776ec8e3e6c0feae9925435528a887a9795024d0aa176060ccd93': layerZeroBridge,
  // PYUSD: CBLELM7O6T2F6VESY5MLVUKQQV4Y3AXEWO626ZAR6QUBYTEO22RHEGHJ
  '1ee6d3eafaf2b10699e884685960b23ef0e3f0095d6588a9e54a933ecb2e9781': layerZeroBridge,
  // USDT0: CBOWOLFSDM5PZXNFIVDMP5NZ7U2GSIHED6H6R446QOHF266XINKUMMF6
  c1e1fce3259166b6bc17ff0085319bb7a312cb4d4ab1dded98e60ae32a43a7ca: layerZeroBridge,
  // USDY: CAJ4WISNJNHNL6EMO75K7L4EBMUUNFTAQ3MFAQAFNLYRTB72B2NYJIIX
  b4c2c0592b7874202fdb88d2b5baa3972b4ee5be298eea3e37582d09af77c72e: layerZeroBridge,
  // Owner of USDT0's manager and bridge: CBCZ5CETG3XR5MZVDC7QBDOTIH6P7MOLUH2SSC52J3NVBYIV45D4QKR6
  '7f59b1e8865ffd1bfb3437707ac5b12d87a3a828827e200e3ac9418809195945': oneSig,
};
