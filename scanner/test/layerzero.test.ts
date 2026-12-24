import { Address, Keypair, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { analyseSacAdmin } from '../src/authority.js';
import { analyseKeyCounts } from '../src/keycount.js';
import { layerZeroBridge, layerZeroSacManager, oneSig } from '../src/layerzero.js';
import { paxosTokenAdmin } from '../src/paxos.js';
import { symbolVec } from '../src/storage.js';
import { traceContractAdmin } from '../src/trace.js';
import type { Capability, ClassicAccount, Holder, SacAdmin } from '../src/types.js';

const g = () => Keypair.random().publicKey();
const c = (n: number) => Address.contract(Buffer.alloc(32, n)).toString();
const addr = (a: string) => Address.fromString(a).toScVal();
const sym = (s: string) => xdr.ScVal.scvSymbol(s);
const u32 = (n: number) => xdr.ScVal.scvU32(n);
const bool = (b: boolean) => xdr.ScVal.scvBool(b);

const SAC = c(1);
const MANAGER = c(2);
const BRIDGE = c(3);
const ONESIG = c(4);
const HASH = { manager: 'a1'.repeat(32), bridge: 'b2'.repeat(32), onesig: 'c3'.repeat(32), paxos: 'd4'.repeat(32) };

interface FakeContract {
  hash: string;
  instance: [string, xdr.ScVal][];
  data?: [xdr.ScVal, xdr.ScVal][];
}

/** A ledger holding these contracts; answers any key it has, like the RPC. */
class Ledger {
  reads = 0;
  constructor(private contracts: Record<string, FakeContract>) {}
  async getLedgerEntries(...keys: xdr.LedgerKey[]) {
    this.reads++;
    const entries = keys.flatMap((k) => {
      if (!xdr.isUnionVariant(k, 'contractData')) return [];
      const { contract, key, durability } = k.contractData;
      const found = this.contracts[Address.fromScAddress(contract).toString()];
      const val = !found ? undefined : key.type === 'scvLedgerKeyContractInstance' ? instanceOf(found) : found.data?.find(([x]) => x.equals(key))?.[1];
      if (!val) return [];
      return [{ val: xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({ ext: xdr.ExtensionPoint.v0(), contract, key, durability, val })) }];
    });
    return { entries };
  }
}

const instanceOf = (f: FakeContract) =>
  xdr.ScVal.scvContractInstance(
    new xdr.ScContractInstance({
      executable: xdr.ContractExecutable.contractExecutableWasm(Buffer.from(f.hash, 'hex')),
      storage: f.instance.map(([k, val]) => new xdr.ScMapEntry({ key: symbolVec(k), val })),
    }),
  );

type Roles = Record<string, { members?: string[]; admin?: string }>;
const lzMember = (role: string, i: number) => xdr.ScVal.scvVec([sym('RoleIndexToAccount'), sym(role), u32(i)]);
const ozMember = (role: string, i: number) =>
  xdr.ScVal.scvVec([
    sym('RoleAccounts'),
    xdr.ScVal.scvMap([new xdr.ScMapEntry({ key: sym('index'), val: u32(i) }), new xdr.ScMapEntry({ key: sym('role'), val: sym(role) })]),
  ]);
const roleData = (roles: Roles, member = lzMember): [xdr.ScVal, xdr.ScVal][] =>
  Object.entries(roles).flatMap(([role, r]) => [
    [symbolVec('RoleAccountsCount', role), u32(r.members?.length ?? 0)] as [xdr.ScVal, xdr.ScVal],
    ...(r.members ?? []).map((m, i) => [member(role, i), addr(m)] as [xdr.ScVal, xdr.ScVal]),
    ...(r.admin ? [[symbolVec('RoleAdmin', role), sym(r.admin)] as [xdr.ScVal, xdr.ScVal]] : []),
  ]);

const manager = (owner: string | undefined, roles: Roles = {}, token = SAC, data: [xdr.ScVal, xdr.ScVal][] = []): FakeContract => ({
  hash: HASH.manager,
  instance: [...(owner ? [['Owner', addr(owner)] as [string, xdr.ScVal]] : []), ['SacToken', addr(token)]],
  data: [...roleData(roles), ...data],
});
const bridge = (owner: string, roles: Roles = {}): FakeContract => ({
  hash: HASH.bridge,
  instance: [['Owner', addr(owner)], ['Endpoint', addr(c(9))], ['OftType', symbolVec('LockUnlock')], ['Token', addr(SAC)], ['DecimalsDiff', u32(1)]],
  data: roleData(roles),
});
const ETH = [1, 2, 3, 4, 5].map((n) => `0x${Buffer.alloc(20, n).toString('hex')}`);
const multisig = (threshold: number, over: { signers?: string[]; executor?: boolean } = {}): FakeContract => ({
  hash: HASH.onesig,
  instance: [['Threshold', u32(threshold)], ['ExecutorRequired', bool(over.executor ?? false)], ['Nonce', xdr.ScVal.scvU64(170n)]],
  data: [[symbolVec('Signers'), xdr.ScVal.scvVec((over.signers ?? ETH).map((s) => xdr.ScVal.scvBytes(Buffer.from(s.slice(2), 'hex'))))]],
});
const paxos = (admin: string, roles: Roles, paused = false): FakeContract => ({
  hash: HASH.paxos,
  instance: [['Admin', addr(admin)], ['Sac', addr(SAC)], ...(paused ? [['Paused', bool(true)] as [string, xdr.ScVal]] : [])],
  data: roleData(roles, ozMember),
});

const account = (id: string, signers = [id], threshold = 1): ClassicAccount => ({
  id,
  signers: signers.map((key) => ({ key, weight: 1, kind: 'ed25519' })),
  thresholds: { low: threshold, med: threshold, high: threshold },
  flags: { authRequired: false, authRevocable: true, authImmutable: false, authClawbackEnabled: true },
});
const locked = account('I', []);

/** Traces MANAGER on this ledger, giving every G-address one key unless listed. */
async function trace(contracts: Record<string, FakeContract>, accounts: Record<string, ClassicAccount> = {}): Promise<SacAdmin> {
  const admin = await traceContractAdmin(new Ledger(contracts), MANAGER, SAC, {
    profiles: { [HASH.manager]: layerZeroSacManager, [HASH.paxos]: paxosTokenAdmin },
    holderProfiles: { [HASH.bridge]: layerZeroBridge, [HASH.onesig]: oneSig },
    asOfLedger: 1,
  });
  const visit = (h: Holder): void => {
    if (h.kind === 'account') h.account = accounts[h.id] ?? account(h.id);
    if (h.kind === 'controlled') h.ways.forEach((w) => w.holders.forEach(visit));
  };
  if (admin.kind === 'managed') admin.routes.forEach((r) => r.holders.forEach(visit));
  return admin;
}

const holders = (a: SacAdmin, cap: Capability) => {
  if (a.kind !== 'managed') throw new Error(a.kind === 'contract' ? a.reason : a.kind);
  return a.routes.filter((r) => r.capability === cap).map((r) => r.holders.map((h) => h.id).join('+')).sort();
};
const keys = (a: SacAdmin, cap: Capability) => analyseKeyCounts(locked, a, SAC)[cap]!;
const verdict = (a: SacAdmin, cap: Capability) => analyseSacAdmin(a, locked, SAC).find((f) => f.capability === cap)!.forgeable;
const reason = (a: SacAdmin) => (a.kind === 'contract' ? a.reason : `traced as ${a.kind}`);

describe('LayerZero SACManager', () => {
  it('the owner and the upgrader reach everything, each other role its own capability', async () => {
    const [owner, up, minter, freezer, claw, admin] = [g(), g(), g(), g(), g(), g()];
    const a = await trace({
      [MANAGER]: manager(owner, {
        UPGRADER_ROLE: { members: [up] },
        MINTER_ROLE: { members: [minter] },
        BLACKLISTER_ROLE: { members: [freezer] },
        CLAWBACK_ROLE: { members: [claw] },
        ADMIN_MANAGER_ROLE: { members: [admin] },
      }),
    });
    expect(holders(a, 'mint')).toEqual([owner, up, minter].sort());
    expect(holders(a, 'freeze')).toEqual([owner, up, freezer].sort());
    expect(holders(a, 'clawback')).toEqual([owner, up, claw].sort());
    expect(holders(a, 'change_sac_admin')).toEqual([owner, up, admin].sort());
  });

  it('follows the chain of admin roles, and stops at a loop', async () => {
    const [owner, minter, helper, boss] = [g(), g(), g(), g()];
    const a = await trace({
      [MANAGER]: manager(owner, {
        MINTER_ROLE: { members: [minter], admin: 'HELPERS' },
        HELPERS: { members: [helper], admin: 'BOSS' },
        BOSS: { members: [boss], admin: 'HELPERS' },
      }),
    });
    expect(holders(a, 'mint')).toEqual([owner, minter, helper, boss].sort());
    expect(holders(a, 'freeze')).toEqual([owner]);
  });

  it('counts a pending owner, and works once the owner has renounced', async () => {
    const [owner, next, minter] = [g(), g(), g()];
    const pending = await trace({ [MANAGER]: manager(owner, {}, SAC, [[symbolVec('PendingOwner'), addr(next)]]) });
    expect(holders(pending, 'mint')).toEqual([owner, next].sort());
    const renounced = await trace({ [MANAGER]: manager(undefined, { MINTER_ROLE: { members: [minter] } }) });
    expect(holders(renounced, 'mint')).toEqual([minter]);
    expect(holders(renounced, 'freeze')).toEqual([]);
  });

  it('roles on another token do not reach this one, but an upgrade does', async () => {
    const [owner, minter] = [g(), g()];
    expect(holders(await trace({ [MANAGER]: manager(owner, { MINTER_ROLE: { members: [minter] } }, c(8)) }), 'mint')).toEqual([owner]);
  });

  it('a member that cannot be read, an unknown key or too many members leave it untraced', async () => {
    const gap = manager(g(), { MINTER_ROLE: { members: [g(), g()] } });
    gap.data = gap.data!.filter(([k]) => !k.equals(lzMember('MINTER_ROLE', 1)));
    expect(reason(await trace({ [MANAGER]: gap }))).toMatch(/member 1 of role "MINTER_ROLE" is missing/);

    const odd = manager(g());
    odd.instance.push(['BackDoor', addr(g())]);
    expect(reason(await trace({ [MANAGER]: odd }))).toMatch(/BackDoor/);

    const crowd = manager(g(), {}, SAC, [[symbolVec('RoleAccountsCount', 'MINTER_ROLE'), u32(5000)]]);
    expect(reason(await trace({ [MANAGER]: crowd }))).toMatch(/5000 members/);
  });
});

describe('a bridge that holds the minter role', () => {
  it('its owner can mint through it; approved messages keep the count an upper bound', async () => {
    const [owner, bridgeOwner] = [g(), g()];
    const a = await trace(
      { [MANAGER]: manager(owner, { MINTER_ROLE: { members: [BRIDGE] } }), [BRIDGE]: bridge(bridgeOwner) },
      { [owner]: account(owner, ['A', 'B', 'C'], 3) },
    );
    expect(keys(a, 'mint')).toEqual({ min: 0, max: 1, keys: [bridgeOwner] });
    expect(keys(a, 'freeze')).toEqual({ min: 3, max: 3, keys: ['A', 'B', 'C'] });
    expect(verdict(a, 'mint')).toBe('yes');
  });

  it('its upgrader counts too, and no weak way in still reads unknown, never closed', async () => {
    const [owner, up] = [g(), g()];
    const contracts = { [MANAGER]: manager(undefined, { MINTER_ROLE: { members: [BRIDGE] } }), [BRIDGE]: bridge(owner, { UPGRADER_ROLE: { members: [up] } }) };
    const shut = account(owner, []);
    expect(keys(await trace(contracts, { [owner]: shut }), 'mint')).toMatchObject({ min: 0, max: 1, keys: [up] });
    const closed = await trace(contracts, { [owner]: shut, [up]: account(up, []) });
    expect(verdict(closed, 'mint')).toBe('unknown');
    expect(keys(closed, 'mint')).toMatchObject({ min: 0, max: null });
  });
});

describe('LayerZero OneSig', () => {
  it('owning the manager and the bridge (mainnet USDT0 shape): at most the threshold, forgeable', async () => {
    const a = await trace({
      [MANAGER]: manager(ONESIG, { MINTER_ROLE: { members: [BRIDGE] } }),
      [BRIDGE]: bridge(ONESIG),
      [ONESIG]: multisig(3),
    });
    for (const cap of ['mint', 'freeze', 'clawback', 'change_sac_admin'] as const) {
      expect(keys(a, cap)).toEqual({ min: 0, max: 3, keys: ETH.slice(0, 3) });
      expect(verdict(a, cap)).toBe('yes');
    }
    if (a.kind !== 'managed') throw new Error(a.kind);
    const viaBridge = a.routes.flatMap((r) => r.holders).find((h) => h.id === BRIDGE);
    expect(viaBridge).toMatchObject({ kind: 'controlled', ways: [{ holders: [{ kind: 'multisig', threshold: 3 }] }] });
  });

  it('as the SAC admin itself', async () => {
    const a = await trace({ [MANAGER]: multisig(2) });
    expect(keys(a, 'mint')).toMatchObject({ min: 0, max: 2 });
  });

  it('an executor, a threshold that does not fit or a repeated signer leave it untraced', async () => {
    const read = (m: FakeContract) => trace({ [MANAGER]: manager(ONESIG), [ONESIG]: m });
    for (const m of [multisig(3, { executor: true }), multisig(0), multisig(6), multisig(2, { signers: [ETH[0]!, ETH[0]!] }), multisig(1, { signers: ['0x01'] })]) {
      const a = await read(m);
      expect(verdict(a, 'mint')).toBe('unknown');
      expect(keys(a, 'mint')).toMatchObject({ min: 0, max: null });
    }
  });
});

describe('Paxos token admin', () => {
  it('maps each role, and lets the supply-controller manager mint', async () => {
    const p = { admin: g(), mgr: g(), minter: g(), trust: g(), claw: g(), pauser: g() };
    const roles: Roles = {
      SC_MGR: { members: [p.mgr] },
      SUP_CTRLR: { members: [p.minter], admin: 'SC_MGR' },
      TRUSTLINE: { members: [p.trust] },
      CLAWBACK: { members: [p.claw] },
      PAUSER: { members: [p.pauser] },
    };
    const a = await trace({ [MANAGER]: paxos(p.admin, roles) });
    expect([...new Set(holders(a, 'mint'))]).toEqual([p.admin, p.mgr, p.minter].sort());
    expect(holders(a, 'freeze')).toEqual([p.admin, p.trust].sort());
    expect(holders(a, 'clawback')).toEqual([p.admin, p.claw].sort());
    expect(holders(a, 'change_sac_admin')).toEqual([p.admin]);

    const paused = await trace({ [MANAGER]: paxos(p.admin, roles, true) });
    expect(holders(paused, 'freeze')).toEqual([p.admin, `${p.trust}+${p.pauser}`].sort());
  });

  it('a pending admin counts', async () => {
    const [admin, next] = [g(), g()];
    const f = paxos(admin, {});
    f.data!.push([symbolVec('PendingAdmin'), addr(next)]);
    expect(holders(await trace({ [MANAGER]: f }), 'change_sac_admin')).toEqual([admin, next].sort());
  });
});
