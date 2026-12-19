/**
 * Relays a signed verdict to the registry. The relayer only pays the fee;
 * the registry trusts the ML-DSA signature, not the relayer.
 *
 * Run end to end on testnet on 19 Dec 2026: see the README for tx hashes.
 */
import { BASE_FEE, Contract, Keypair, TransactionBuilder, nativeToScVal, rpc, xdr } from '@stellar/stellar-sdk';
import type { NetworkConfig } from './network.js';

function bytes(b: Uint8Array): xdr.ScVal {
  return nativeToScVal(Buffer.from(b), { type: 'bytes' });
}

function u32(n: number): xdr.ScVal {
  return nativeToScVal(n, { type: 'u32' });
}

async function invoke(net: NetworkConfig, relayerSecret: string, contractId: string, method: string, args: xdr.ScVal[]): Promise<string> {
  const server = new rpc.Server(net.rpcUrl);
  const relayer = Keypair.fromSecret(relayerSecret);
  const source = await server.getAccount(relayer.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: net.passphrase })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(60)
    .build();
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(relayer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === 'ERROR') throw new Error(`send failed: ${JSON.stringify(sent.errorResult)}`);
  const done = await server.pollTransaction(sent.hash);
  if (done.status !== 'SUCCESS') throw new Error(`transaction ${sent.hash} ended as ${done.status}`);
  return sent.hash;
}

export function registerScanner(net: NetworkConfig, relayerSecret: string, registryId: string, publicKey: Uint8Array) {
  return invoke(net, relayerSecret, registryId, 'register_scanner', [bytes(publicKey)]);
}

export interface SubmitArgs {
  scannerId: Uint8Array;
  subjectHash: Uint8Array;
  reportHash: Uint8Array;
  verdict: number;
  scannedLedger: number;
  signature: Uint8Array;
}

export function submitAttestation(net: NetworkConfig, relayerSecret: string, registryId: string, a: SubmitArgs) {
  return invoke(net, relayerSecret, registryId, 'attest', [
    bytes(a.scannerId),
    bytes(a.subjectHash),
    bytes(a.reportHash),
    u32(a.verdict),
    u32(a.scannedLedger),
    bytes(a.signature),
  ]);
}
