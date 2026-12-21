import { Address, Keypair, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { fiatTokenAdmin, mgusdMinterGateway, symbolVec, traceAdmin, type ContractState } from '../src/profiles.js';
import { traceContractAdmin } from '../src/trace.js';
import type { Capability, Route } from '../src/types.js';

const g = () => Keypair.random().publicKey();
const c = (n: number) => Address.contract(Buffer.alloc(32, n)).toString();
const addr = (a: string) => Address.fromString(a).toScVal();
const sym = (s: string) => xdr.ScVal.scvSymbol(s);
const role = (r: string) => xdr.ScVal.scvMap([new xdr.ScMapEntry({ key: sym('role'), val: sym(r) })]);
const entry = (key: xdr.ScVal, val: xdr.ScVal) => new xdr.ScMapEntry({ key, val });

const SAC = c(1);
const ADMIN_CONTRACT = c(2);
const people = { owner: g(), admin: g(), pauser: g(), blocklister: g(), controller: g() };
const MINTER = c(3);
const ALLOW_ASSET = c(4);

/** Instance storage shaped like testnet USDC's admin contract (Dec 2026). */
function storage(over: { mintAsset?: string; paused?: boolean; extraEntries?: xdr.ScMapEntry[] } = {}): xdr.ScMapEntry[] {
  return [
    entry(sym('MIGRATING'), xdr.ScVal.scvBool(true)),
    entry(symbolVec('MintAsset'), addr(over.mintAsset ?? SAC)),
    entry(xdr.ScVal.scvVec([sym('Minters'), addr(MINTER)]), addr(ALLOW_ASSET)),
    entry(symbolVec('Owner'), addr(people.owner)),
    entry(symbolVec('Paused'), xdr.ScVal.scvBool(over.paused ?? false)),
    entry(role('admin'), addr(people.admin)),
    entry(role('blocklister'), addr(people.blocklister)),
    entry(role('minter_asset_controller'), addr(people.controller)),
    entry(role('pauser'), addr(people.pauser)),
    ...(over.extraEntries ?? []),
  ];
}

function state(over: Parameters<typeof storage>[0] = {}): ContractState {
  return { id: ADMIN_CONTRACT, sacId: SAC, instance: storage(over), extra: {} };
}

function routes(s: ContractState): Route[] {
  const r = fiatTokenAdmin.routes(s);
  if ('mismatch' in r) throw new Error(r.mismatch);
  return r;
}

/** capability → sorted list of "holder ids joined by +" */
function byCap(rs: Route[]): Partial<Record<Capability, string[]>> {
  const out: Partial<Record<Capability, string[]>> = {};
  for (const r of rs) (out[r.capability] ??= []).push(r.holders.map((h) => h.id).join('+'));
  for (const k of Object.keys(out) as Capability[]) out[k]!.sort();
  return out;
}

describe('fiatTokenAdmin profile', () => {
  it('maps every role to the capabilities its code can reach', () => {
    const m = byCap(routes(state()));
    expect(m.change_sac_admin).toEqual([people.admin]);
    expect(m.clawback).toEqual([people.admin]);
    expect(m.freeze).toEqual([people.admin, people.blocklister, people.owner].sort());
    expect(m.mint).toEqual([people.admin, people.controller, people.owner, MINTER].sort());
  });

  it('a minter route is held by the minter contract, so it can only be unknown', () => {
    const minter = routes(state()).find((r) => r.holders[0]?.id === MINTER)!;
    expect(minter.holders).toEqual([{ kind: 'contract', id: MINTER }]);
    expect(minter.via).toContain(ALLOW_ASSET);
  });

  it('when MintAsset is another token, only the admin (via upgrade) reaches this SAC', () => {
    const m = byCap(routes(state({ mintAsset: c(9) })));
    for (const cap of ['mint', 'freeze', 'clawback', 'change_sac_admin'] as const) expect(m[cap]).toEqual([people.admin]);
  });

  it('while paused, configure_minter and swap_mint also need the pauser; the owner can appoint one', () => {
    const rs = routes(state({ paused: true }));
    const controller = rs.find((r) => r.holders[0]?.id === people.controller)!;
    expect(controller.holders.map((h) => h.id)).toEqual([people.controller, people.pauser]);
    const minter = rs.find((r) => r.holders[0]?.id === MINTER)!;
    expect(minter.holders.map((h) => h.id)).toEqual([MINTER, people.pauser]);
    const ownerMint = rs.find((r) => r.capability === 'mint' && r.holders[0]?.id === people.owner)!;
    expect(ownerMint.holders).toHaveLength(1);
  });

  it('pending admin and pending owner get the same routes as the role they can accept', () => {
    const pendingAdmin = g();
    const pendingOwner = g();
    const m = byCap(routes({ ...state(), extra: { pendingAdmin: addr(pendingAdmin), pendingOwner: addr(pendingOwner) } }));
    expect(m.change_sac_admin).toContain(pendingAdmin);
    expect(m.mint).toContain(pendingOwner);
    expect(m.freeze).toContain(pendingOwner);
    expect(m.change_sac_admin).not.toContain(pendingOwner);
  });

  it('storage the source does not explain leaves the contract untraced', () => {
    const odd = state({ extraEntries: [entry(symbolVec('Backdoor'), addr(g()))] });
    const traced = traceAdmin(fiatTokenAdmin, odd);
    expect(traced.kind).toBe('contract');
    expect(traced.kind === 'contract' && traced.reason).toMatch(/Backdoor/);

    const noAdmin = state();
    noAdmin.instance = noAdmin.instance.filter((e) => !e.key.equals(role('admin')));
    expect(traceAdmin(fiatTokenAdmin, noAdmin).kind).toBe('contract');
  });
});

describe('mgusdMinterGateway profile', () => {
  const m = { admin: g(), minter: g(), ftm: g(), yrm: g(), block: g(), unblock: g(), pauserA: g(), pauserB: g() };
  const keyed = (name: string, a: string) => xdr.ScVal.scvVec([sym(name), addr(a)]);
  /** Instance storage shaped like testnet TMGUSD's gateway (Dec 2026). */
  const gateway = (over: { sacToken?: string; paused?: boolean; extraEntries?: xdr.ScMapEntry[] } = {}): ContractState => ({
    id: ADMIN_CONTRACT,
    sacId: SAC,
    extra: {},
    instance: [
      entry(symbolVec('Admin'), addr(m.admin)),
      entry(keyed('BlockOperator', m.block), xdr.ScVal.scvVoid()),
      entry(symbolVec('ForcedTransferManager'), addr(m.ftm)),
      entry(symbolVec('Minter'), addr(m.minter)),
      entry(symbolVec('Paused'), xdr.ScVal.scvBool(over.paused ?? false)),
      entry(keyed('Pauser', m.pauserA), xdr.ScVal.scvVoid()),
      entry(keyed('Pauser', m.pauserB), xdr.ScVal.scvVoid()),
      entry(symbolVec('SacToken'), addr(over.sacToken ?? SAC)),
      entry(keyed('UnblockOperator', m.unblock), xdr.ScVal.scvVoid()),
      entry(symbolVec('YieldRecipient'), addr(g())),
      entry(symbolVec('YieldRecipientManager'), addr(m.yrm)),
      entry(symbolVec('YieldState'), xdr.ScVal.scvMap([])),
      ...(over.extraEntries ?? []),
    ],
  });
  const gwRoutes = (st: ContractState) => {
    const r = mgusdMinterGateway.routes(st);
    if ('mismatch' in r) throw new Error(r.mismatch);
    return r;
  };

  it('maps each role to what its code can do to the SAC', () => {
    const b = byCap(gwRoutes(gateway()));
    expect(b.change_sac_admin).toEqual([m.admin, m.admin]); // upgrade, transfer_sac_admin
    expect(b.mint).toEqual([m.admin, m.minter, m.yrm].sort());
    expect(b.clawback).toEqual([m.admin, m.ftm, m.minter].sort());
    expect(b.freeze).toEqual([m.admin, m.block].sort());
    // Unblock operators can only unfreeze; the yield recipient only receives.
    expect(JSON.stringify(b)).not.toContain(m.unblock);
  });

  it('while paused, minting needs the minter and any one pauser; force_transfer and block_user do not', () => {
    const rs = gwRoutes(gateway({ paused: true }));
    const mints = rs.filter((r) => r.capability === 'mint' && r.holders[0]?.id === m.minter);
    expect(mints.map((r) => r.holders.map((h) => h.id))).toEqual([
      [m.minter, m.pauserA],
      [m.minter, m.pauserB],
    ]);
    expect(rs.find((r) => r.holders[0]?.id === m.ftm)!.holders).toHaveLength(1);
    expect(rs.find((r) => r.holders[0]?.id === m.block)!.holders).toHaveLength(1);
  });

  it('when SacToken is another token, only the admin (via upgrade) reaches this SAC', () => {
    const b = byCap(gwRoutes(gateway({ sacToken: c(9) })));
    for (const cap of ['mint', 'freeze', 'clawback', 'change_sac_admin'] as const) expect(b[cap]).toEqual([m.admin]);
  });

  it('storage the source does not explain leaves it untraced', () => {
    expect(traceAdmin(mgusdMinterGateway, gateway({ extraEntries: [entry(symbolVec('Owner'), addr(g()))] })).kind).toBe('contract');
  });
});

describe('traceContractAdmin', () => {
  const HASH = 'ab'.repeat(32);
  const instance = (executable: xdr.ContractExecutable, store: xdr.ScMapEntry[]) =>
    xdr.LedgerEntryData.contractData(
      new xdr.ContractDataEntry({
        ext: xdr.ExtensionPoint.v0(),
        contract: Address.fromString(ADMIN_CONTRACT).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
        val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({ executable, storage: store })),
      }),
    );
  const temp = (key: xdr.ScVal, val: xdr.ScVal) =>
    xdr.LedgerEntryData.contractData(
      new xdr.ContractDataEntry({
        ext: xdr.ExtensionPoint.v0(),
        contract: Address.fromString(ADMIN_CONTRACT).toScAddress(),
        key,
        durability: xdr.ContractDataDurability.temporary,
        val,
      }),
    );
  /** Answers the instance read first, then the extra-key read. */
  const reader = (...answers: xdr.LedgerEntryData[][]) => {
    let call = 0;
    return { getLedgerEntries: async () => ({ entries: (answers[call++] ?? []).map((val) => ({ val })) }) };
  };
  const wasm = () => xdr.ContractExecutable.contractExecutableWasm(Buffer.from(HASH, 'hex'));

  it('applies the profile pinned to the wasm hash, reading pending roles from temporary storage', async () => {
    const pending = g();
    const r = await traceContractAdmin(
      reader([instance(wasm(), storage())], [temp(symbolVec('PendingAdmin'), addr(pending))]),
      ADMIN_CONTRACT,
      SAC,
      { profiles: { [HASH]: fiatTokenAdmin }, asOfLedger: 1 },
    );
    expect(r.kind).toBe('managed');
    if (r.kind !== 'managed') return;
    expect(r.routes.some((x) => x.capability === 'change_sac_admin' && x.holders[0]?.id === pending)).toBe(true);
  });

  it('an unknown wasm hash is an untraced contract, never trusted by name', async () => {
    const r = await traceContractAdmin(reader([instance(wasm(), storage())]), ADMIN_CONTRACT, SAC, { profiles: {}, asOfLedger: 1 });
    expect(r).toMatchObject({ kind: 'contract', id: ADMIN_CONTRACT });
    expect(r.kind === 'contract' && r.reason).toMatch(/abababababab/);
  });

  it('an RPC failure or a missing instance is an untraced contract', async () => {
    const failing = { getLedgerEntries: async () => Promise.reject({ code: 500, message: 'boom' }) };
    expect(await traceContractAdmin(failing, ADMIN_CONTRACT, SAC, { asOfLedger: 1 })).toMatchObject({ kind: 'contract', reason: expect.stringMatching(/boom/) });
    expect((await traceContractAdmin(reader([]), ADMIN_CONTRACT, SAC, { asOfLedger: 1 })).kind).toBe('contract');
  });
});
