/**
 * End-to-end demo on testnet, from nothing, with throwaway keys:
 *
 *   npm run demo:pool
 *
 * It issues two tokens that differ in one thing. LOCKED's issuer has given up
 * its key; WEAK's issuer still has one. The real scanner scans both, a new
 * ML-DSA key signs the verdicts, the registry verifies them on chain, and a new
 * lending pool that trusts that key takes LOCKED and refuses WEAK.
 *
 * All keys live in memory only. `--wasm FILE` uploads a local build of the pool
 * instead of using the one already on testnet.
 */
import { readFileSync } from 'node:fs';
import {
  Address, Asset, BASE_FEE, Contract, Keypair, Operation, SorobanDataBuilder, TransactionBuilder,
  hash, nativeToScVal, rpc, scValToNative, xdr,
} from '@stellar/stellar-sdk';
import { newScannerKey, scannerId, signAttestation } from '../src/attest.js';
import { describeKeyCount } from '../src/keycount.js';
import { NETWORKS } from '../src/network.js';
import { networkId, reportHash, subjectHash, toHex } from '../src/report.js';
import { parseSubject, scanAsset } from '../src/scan.js';
import { registerScanner, submitAttestation } from '../src/submit.js';
import { VERDICT_CODE } from '../src/types.js';

const net = NETWORKS.testnet;
const server = new rpc.Server(net.rpcUrl);
const REGISTRY_ID = 'CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2';
/** contracts/demo-pool, already uploaded to testnet. */
const POOL_WASM_HASH = '0d196875affb7b20cb50bdec5cfad4b8fdba43e7b2b4a935c7dd1546ef675bd9';
const MAX_AGE_LEDGERS = 518_400; // about 30 days
const UNIT = 10_000_000n;
const TESTNET_USDC = new Asset('USDC', 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5');
const POOL_ERRORS: Record<string, string> = { '1': 'CollateralExposed', '2': 'CollateralUnknown', '5': 'Undercollateralized' };

const link = (kind: 'tx' | 'contract', id: string) => `https://stellar.expert/explorer/testnet/${kind}/${id}`;
const show = (what: string, tx: string) => console.log(`  ${what.padEnd(50)} ${link('tx', tx)}`);
const step = (title: string) => console.log(`\n${title}`);

async function build(source: Keypair, ops: xdr.Operation[], sorobanData?: xdr.SorobanTransactionData) {
  const b = new TransactionBuilder(await server.getAccount(source.publicKey()), {
    fee: String(Number(BASE_FEE) * 100 * ops.length),
    networkPassphrase: net.passphrase,
  });
  for (const op of ops) b.addOperation(op);
  if (sorobanData) b.setSorobanData(sorobanData);
  return b.setTimeout(60).build();
}

async function send(tx: Awaited<ReturnType<typeof build>>, signers: Keypair[]) {
  tx.sign(...signers);
  const sent = await server.sendTransaction(tx);
  if (sent.status !== 'PENDING') throw new Error(`send failed: ${sent.status} ${JSON.stringify(sent.errorResult)}`);
  return { hash: sent.hash, done: await server.pollTransaction(sent.hash, { attempts: 30 }) };
}

async function classic(source: Keypair, ops: xdr.Operation[], ...others: Keypair[]): Promise<string> {
  const { hash: h, done } = await send(await build(source, ops), [source, ...others]);
  if (done.status !== 'SUCCESS') throw new Error(`transaction ${h} ended as ${done.status}`);
  return h;
}

async function soroban(source: Keypair, op: xdr.Operation): Promise<{ hash: string; value: xdr.ScVal | undefined }> {
  const { hash: h, done } = await send(await server.prepareTransaction(await build(source, [op])), [source]);
  if (done.status !== 'SUCCESS') throw new Error(`transaction ${h} ended as ${done.status}`);
  return { hash: h, value: done.returnValue };
}

const addr = (a: string) => new Address(a).toScVal();
const assetArgs = (a: Asset) => [nativeToScVal(a.getCode(), { type: 'string' }), addr(a.getIssuer()!)];
const i128 = (n: bigint) => nativeToScVal(n, { type: 'i128' });

/** The pool's error name if the call is refused, or null if it would succeed. */
async function refusal(source: Keypair, op: xdr.Operation): Promise<string | null> {
  const sim = await server.simulateTransaction(await build(source, [op]));
  if (!rpc.Api.isSimulationError(sim)) return null;
  const code = /Error\(Contract, #(\d+)\)/.exec(sim.error)?.[1];
  const name = code && POOL_ERRORS[code];
  if (!name) throw new Error(`unexpected failure: ${sim.error}`);
  return name;
}

/**
 * A refused call fails in simulation, so normally it never reaches the ledger.
 * To leave a record judges can open, send it anyway, borrowing the ledger
 * footprint of `verdict`, which reads exactly what a refused deposit reads.
 */
async function sendRefused(user: Keypair, pool: Contract, asset: Asset, amount: bigint): Promise<string> {
  const read = await server.simulateTransaction(await build(user, [pool.call('verdict', ...assetArgs(asset))]));
  if (!rpc.Api.isSimulationSuccess(read)) throw new Error('could not simulate verdict');
  const args = [addr(user.publicKey()), ...assetArgs(asset), i128(amount)];
  const invocation = new xdr.InvokeContractArgs({ contractAddress: pool.address().toScAddress(), functionName: 'deposit', args });
  const op = Operation.invokeHostFunction({
    func: xdr.HostFunction.hostFunctionTypeInvokeContract(invocation),
    auth: [
      new xdr.SorobanAuthorizationEntry({
        credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
        rootInvocation: new xdr.SorobanAuthorizedInvocation({
          function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invocation),
          subInvocations: [],
        }),
      }),
    ],
  });
  const data = new SorobanDataBuilder(read.transactionData.build()).setResources(20_000_000, 100_000, 0).setResourceFee(10_000_000).build();
  const { hash: h, done } = await send(await build(user, [op], data), [user]);
  if (done.status !== 'FAILED') throw new Error(`expected ${h} to be refused, got ${done.status}`);
  return h;
}

async function main(): Promise<void> {
  const [user, lockedIssuer, weakIssuer] = [Keypair.random(), Keypair.random(), Keypair.random()];
  const locked = new Asset('LOCKED', lockedIssuer.publicKey());
  const weak = new Asset('WEAK', weakIssuer.publicKey());
  const subject = (a: Asset) => `${a.getCode()}:${a.getIssuer()}`;

  step('1. Two tokens, identical except for the issuer key');
  await server.fundAddress(user.publicKey());
  const issue = (asset: Asset, issuer: Keypair) => [
    Operation.createAccount({ destination: issuer.publicKey(), startingBalance: '20' }),
    Operation.changeTrust({ asset }),
    Operation.payment({ source: issuer.publicKey(), destination: user.publicKey(), asset, amount: '1000' }),
  ];
  show('issue 1000 LOCKED and 1000 WEAK', await classic(user, [...issue(locked, lockedIssuer), ...issue(weak, weakIssuer)], lockedIssuer, weakIssuer));
  await Promise.all([
    soroban(lockedIssuer, Operation.createStellarAssetContract({ asset: locked })),
    soroban(weakIssuer, Operation.createStellarAssetContract({ asset: weak })),
  ]);
  show("remove LOCKED's only issuer key", await classic(lockedIssuer, [Operation.setOptions({ masterWeight: 0 })]));

  step('2. Scan both, sign with ML-DSA-65, record on chain');
  const key = newScannerKey();
  const scanner = scannerId(key.publicKey);
  show(`register scanner ${toHex(scanner).slice(0, 8)}…`, await registerScanner(net, weakIssuer.secret(), REGISTRY_ID, key.publicKey));
  await horizonSees(lockedIssuer.publicKey());
  for (const asset of [locked, weak]) {
    const report = await scanAsset(parseSubject(subject(asset)), net);
    const fields = {
      subjectHash: subjectHash(report.subject),
      reportHash: reportHash(report),
      verdict: VERDICT_CODE[report.verdict],
      scannedLedger: report.scannedLedger,
      networkId: networkId(net.passphrase),
    };
    const signature = signAttestation(key, fields);
    const tx = await submitAttestation(net, weakIssuer.secret(), REGISTRY_ID, { scannerId: scanner, ...fields, signature });
    const mint = report.keyCounts.mint;
    show(`${asset.getCode()}: ${report.verdict} (to mint: ${mint ? describeKeyCount(mint) : 'not known'})`, tx);
  }

  step('3. A lending pool that trusts this scanner');
  const wasm = process.argv.indexOf('--wasm');
  let wasmHash: Uint8Array = Buffer.from(POOL_WASM_HASH, 'hex');
  if (wasm > 0) {
    const code = readFileSync(process.argv[wasm + 1]!);
    show(`upload wasm ${toHex(hash(code)).slice(0, 8)}…`, (await soroban(user, Operation.uploadContractWasm({ wasm: code }))).hash);
    wasmHash = hash(code);
  }
  const deployed = await soroban(
    user,
    Operation.createCustomContract({
      address: new Address(user.publicKey()),
      wasmHash,
      constructorArgs: [
        addr(REGISTRY_ID),
        nativeToScVal(Buffer.from(scanner), { type: 'bytes' }),
        nativeToScVal(MAX_AGE_LEDGERS, { type: 'u32' }),
        addr(Asset.native().contractId(net.passphrase)), // it lends XLM
      ],
    }),
  );
  const poolId = scValToNative(deployed.value!) as string;
  const pool = new Contract(poolId);
  show('deploy', deployed.hash);
  console.log(`  ${'pool'.padEnd(50)} ${link('contract', poolId)}`);
  const xlm = new Contract(Asset.native().contractId(net.passphrase));
  show('add 1000 XLM to lend', (await soroban(user, xlm.call('transfer', addr(user.publicKey()), addr(poolId), i128(1000n * UNIT)))).hash);

  step('4. Offer both as collateral');
  const me = addr(user.publicKey());
  const deposit = (a: Asset, n: bigint) => pool.call('deposit', me, ...assetArgs(a), i128(n * UNIT));
  const borrow = (a: Asset, n: bigint) => pool.call('borrow', me, ...assetArgs(a), i128(n * UNIT));
  show('ACCEPTED  deposit 1000 LOCKED', (await soroban(user, deposit(locked, 1000n))).hash);
  show('ACCEPTED  borrow 500 XLM against it', (await soroban(user, borrow(locked, 500n))).hash);

  const expect = async (op: xdr.Operation, want: string) => {
    const got = await refusal(user, op);
    if (got !== want) throw new Error(`expected ${want}, got ${got ?? 'success'}`);
    return got;
  };
  const why = await expect(deposit(weak, 1000n), 'CollateralExposed');
  show(`REFUSED   deposit 1000 WEAK (${why})`, await sendRefused(user, pool, weak, 1000n * UNIT));
  console.log(`  REFUSED   testnet USDC, which this scanner never scanned (${await expect(deposit(TESTNET_USDC, 1n), 'CollateralUnknown')}, simulated)`);
  console.log(`  REFUSED   borrow 1 XLM more than half the collateral (${await expect(borrow(locked, 1n), 'Undercollateralized')}, simulated)`);
  console.log(`\nLOCKED ${subject(locked)}\nWEAK   ${subject(weak)}\nscanner ${toHex(scanner)}`);
}

/** The scanner reads issuers from Horizon, which can trail the RPC by a ledger or two. */
async function horizonSees(lockedIssuer: string): Promise<void> {
  for (let i = 0; i < 30; i++) {
    const res = await fetch(`${net.horizonUrl}/accounts/${lockedIssuer}`);
    if (res.ok) {
      const { signers } = (await res.json()) as { signers: { weight: number }[] };
      if (signers.every((s) => s.weight === 0)) return;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('Horizon did not catch up in 30 seconds');
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
