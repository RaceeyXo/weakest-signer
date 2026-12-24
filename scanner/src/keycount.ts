/**
 * How many keys must be stolen to use a capability?
 *
 * The verdict asks about a quantum attacker. This asks about an ordinary one:
 * what is the smallest set of distinct keys whose theft is enough? The
 * authority behind a capability is turned into a small and/or formula over
 * keys, and the smallest set of keys that satisfies it is searched for.
 *
 * Pure functions, no network. A key counts the same whatever its scheme: an
 * ML-DSA key can be stolen too. Parts the scanner cannot trace make the answer
 * a range, never a guess.
 */
import { ruleApplies } from './authority.js';
import type {
  AccountSigner,
  Capability,
  ClassicAccount,
  Holder,
  KeyCount,
  SacAdmin,
  SmartAccount,
  ThresholdLevel,
} from './types.js';

export type Auth =
  | { kind: 'key'; key: string }
  | { kind: 'untraced' }
  | { kind: 'any'; of: Auth[] }
  | { kind: 'all'; of: Auth[] }
  /** Enough weight from these members. */
  | { kind: 'weight'; needed: number; members: { auth: Auth; weight: number }[] };

const any = (of: Auth[]): Auth => ({ kind: 'any', of });
const all = (of: Auth[]): Auth => ({ kind: 'all', of });
const UNTRACED: Auth = { kind: 'untraced' };

/** Can someone holding `keys` authorise this? `untraced` is what to assume of parts we cannot see. */
export function satisfied(a: Auth, keys: ReadonlySet<string>, untraced: boolean): boolean {
  switch (a.kind) {
    case 'key':
      return keys.has(a.key);
    case 'untraced':
      return untraced;
    case 'any':
      return a.of.some((x) => satisfied(x, keys, untraced));
    case 'all':
      return a.of.every((x) => satisfied(x, keys, untraced));
    case 'weight':
      return a.members.reduce((w, m) => w + (satisfied(m.auth, keys, untraced) ? m.weight : 0), 0) >= a.needed;
  }
}

function keysIn(a: Auth, out = new Set<string>()): Set<string> {
  if (a.kind === 'key') out.add(a.key);
  else if (a.kind === 'any' || a.kind === 'all') a.of.forEach((x) => keysIn(x, out));
  else if (a.kind === 'weight') a.members.forEach((m) => keysIn(m.auth, out));
  return out;
}

function* subsets(keys: string[], size: number, from = 0): Generator<string[]> {
  if (size === 0) {
    yield [];
    return;
  }
  for (let i = from; i <= keys.length - size; i++) {
    for (const rest of subsets(keys, size - 1, i + 1)) yield [keys[i]!, ...rest];
  }
}

/** Sets tried before settling for bounds; far above any real multisig we have seen. */
const SEARCH_LIMIT = 100_000;

interface Smallest {
  /** No set smaller than this works. */
  atLeast: number;
  /** A set that works. */
  keys: string[];
}

function smallest(a: Auth, untraced: boolean, limit: number): Smallest | null {
  const keys = [...keysIn(a)];
  if (!satisfied(a, new Set(keys), untraced)) return null;
  let tried = 0;
  for (let size = 0; size <= keys.length; size++) {
    for (const set of subsets(keys, size)) {
      if (satisfied(a, new Set(set), untraced)) return { atLeast: size, keys: set };
      if (++tried >= limit) {
        // Too many to try them all: drop keys while the rest still works. The
        // result is a real working set, so it is a sound upper bound.
        const left = new Set(keys);
        for (const k of keys) {
          left.delete(k);
          if (!satisfied(a, left, untraced)) left.add(k);
        }
        return { atLeast: size, keys: [...left] };
      }
    }
  }
  return null;
}

export function countKeys(a: Auth, limit = SEARCH_LIMIT): KeyCount {
  const known = smallest(a, false, limit); // untraced parts never help: an upper bound
  const best = smallest(a, true, limit); // untraced parts always help: a lower bound
  return { min: best ? best.atLeast : null, max: known ? known.keys.length : null, keys: known ? known.keys : [] };
}

/**
 * A classic account at a threshold. Whoever reaches the high threshold can
 * lower the others with SetOptions, so the easier of the two is what counts.
 */
export function accountAuth(account: ClassicAccount, level: ThresholdLevel): Auth {
  const needed = Math.max(Math.min(account.thresholds[level], account.thresholds.high), 1);
  return {
    kind: 'weight',
    needed,
    members: account.signers
      .filter((s) => s.weight > 0)
      .map((s) => ({
        // A pre-authorised transaction is not a key: it allows one fixed
        // transaction we have not seen. An unmapped signer type is not known.
        auth: s.kind === 'preauth_tx' || s.kind === 'contract' ? UNTRACED : { kind: 'key', key: s.key },
        weight: s.weight,
      })),
  };
}

function signerAuth(s: AccountSigner, target: string, depth: number): Auth {
  if (s.kind === 'delegated') return holderAuth(s.holder, target, depth);
  return s.scheme && s.key ? { kind: 'key', key: s.key } : UNTRACED;
}

/** Any one applicable rule is enough; a rule without policies needs all its signers. */
function smartAuth(smart: SmartAccount, target: string, depth = 0): Auth {
  if (depth > 2) return UNTRACED;
  return any(
    smart.rules
      .filter((r) => ruleApplies(r, smart, target))
      .map((r) => (r.policies.length > 0 ? UNTRACED : all(r.signers.map((s) => signerAuth(s, target, depth + 1))))),
  );
}

function holderAuth(h: Holder, target: string, depth = 0): Auth {
  if (h.kind === 'smart_account') return smartAuth(h.smart, target, depth);
  if (h.kind === 'multisig') {
    const signers: Auth = {
      kind: 'weight',
      needed: h.threshold,
      members: h.signers.map((s) => ({ auth: { kind: 'key', key: s.key }, weight: 1 })),
    };
    return h.untraced ? any([signers, UNTRACED]) : signers;
  }
  if (h.kind === 'controlled') {
    if (depth > 2) return UNTRACED;
    const ways = h.ways.map((w) => (w.holders.length === 0 ? UNTRACED : all(w.holders.map((x) => holderAuth(x, h.id, depth + 1)))));
    return any(h.untraced ? [...ways, UNTRACED] : ways);
  }
  // Soroban require_auth on a G-address checks the medium threshold.
  return h.kind === 'account' && h.account ? accountAuth(h.account, 'med') : UNTRACED;
}

function adminAuth(admin: SacAdmin, issuer: ClassicAccount, capability: Capability, sacId: string): Auth {
  switch (admin.kind) {
    case 'none':
      return any([]);
    case 'account': {
      const account = admin.id === issuer.id ? issuer : admin.account;
      return account ? accountAuth(account, 'med') : UNTRACED;
    }
    case 'smart_account':
      return smartAuth(admin.smart, sacId);
    case 'managed':
      return any(
        admin.routes
          .filter((r) => r.capability === capability)
          .map((r) => (r.holders.length === 0 ? UNTRACED : all(r.holders.map((h) => holderAuth(h, admin.id))))),
      );
    case 'contract':
    case 'unreadable':
      return UNTRACED;
  }
}

/**
 * Key counts for the same capabilities the findings cover. Minting, freezing
 * and clawing back also count the detour of taking the SAC admin role first.
 */
export function analyseKeyCounts(issuer: ClassicAccount, admin: SacAdmin, sacId = ''): Partial<Record<Capability, KeyCount>> {
  const viaAdmin = (c: Capability) => [adminAuth(admin, issuer, c, sacId), adminAuth(admin, issuer, 'change_sac_admin', sacId)];
  const out: Partial<Record<Capability, KeyCount>> = {
    take_over_issuer: countKeys(accountAuth(issuer, 'high')),
    mint: countKeys(any([accountAuth(issuer, 'med'), ...viaAdmin('mint')])),
  };
  if (issuer.flags.authRevocable) out.freeze = countKeys(any([accountAuth(issuer, 'low'), ...viaAdmin('freeze')]));
  if (issuer.flags.authClawbackEnabled) out.clawback = countKeys(any([accountAuth(issuer, 'med'), ...viaAdmin('clawback')]));
  if (admin.kind !== 'none') out.change_sac_admin = countKeys(adminAuth(admin, issuer, 'change_sac_admin', sacId));
  return out;
}

const plural = (n: number) => `${n} key${n === 1 ? '' : 's'}`;

/** Short form for tables and headings, e.g. "2 keys", "at most 1 key", "no key can", "not known". */
export function describeKeyCount(k: KeyCount): string {
  if (k.max === null) return k.min === null ? 'no key can' : 'not known';
  return k.min === k.max ? plural(k.max) : `at most ${plural(k.max)}`;
}

/** One sentence answering "how many stolen keys does it take?". */
export function explainKeyCount(k: KeyCount): string {
  if (k.max === null) {
    return k.min === null
      ? 'No set of keys can do this: every route is locked.'
      : 'It depends on a contract the scanner could not trace, so no number is given.';
  }
  const partial = k.min === k.max ? '' : ' Not every route could be fully checked, so it could take fewer.';
  return k.max === 0 ? 'No signature is needed at all.' : `Stealing ${plural(k.max)} is enough.${partial}`;
}
