import type { ClassicAccount, KeyKind, Signer } from './types.js';

interface HorizonSigner {
  key: string;
  weight: number;
  type: string;
}

interface HorizonAccount {
  id: string;
  signers: HorizonSigner[];
  thresholds: { low_threshold: number; med_threshold: number; high_threshold: number };
  flags: {
    auth_required: boolean;
    auth_revocable: boolean;
    auth_immutable: boolean;
    auth_clawback_enabled: boolean;
  };
}

interface HorizonLedgers {
  _embedded: { records: { sequence: number }[] };
}

export function signerKind(horizonType: string): KeyKind {
  switch (horizonType) {
    case 'ed25519_public_key':
      return 'ed25519';
    case 'sha256_hash':
      return 'sha256_hash';
    case 'preauth_tx':
      return 'preauth_tx';
    case 'ed25519_signed_payload':
      // Still an Ed25519 signature, just over a payload.
      return 'ed25519';
    default:
      // A new signer type (for example the 2027 ML-DSA classic signer) must
      // be mapped explicitly; until then treat it as unknown.
      return 'contract';
  }
}

export function parseAccount(raw: HorizonAccount): ClassicAccount {
  const signers: Signer[] = raw.signers.map((s) => ({
    key: s.key,
    kind: signerKind(s.type),
    weight: s.weight,
  }));
  return {
    id: raw.id,
    signers,
    thresholds: {
      low: raw.thresholds.low_threshold,
      med: raw.thresholds.med_threshold,
      high: raw.thresholds.high_threshold,
    },
    flags: {
      authRequired: raw.flags.auth_required,
      authRevocable: raw.flags.auth_revocable,
      authImmutable: raw.flags.auth_immutable,
      authClawbackEnabled: raw.flags.auth_clawback_enabled,
    },
  };
}

async function getJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  if (!res.ok) {
    throw new Error(`Horizon ${res.status} for ${url}`);
  }
  return (await res.json()) as T;
}

export async function loadAccount(horizonUrl: string, id: string): Promise<ClassicAccount> {
  return parseAccount(await getJson<HorizonAccount>(`${horizonUrl}/accounts/${id}`));
}

export async function latestLedger(horizonUrl: string): Promise<number> {
  const page = await getJson<HorizonLedgers>(`${horizonUrl}/ledgers?order=desc&limit=1`);
  const seq = page._embedded.records[0]?.sequence;
  if (seq === undefined) throw new Error('Horizon returned no ledgers');
  return seq;
}
