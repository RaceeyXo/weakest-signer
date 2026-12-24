import { rpc } from '@stellar/stellar-sdk';
import { fromHex, sha256Web } from '../../scanner/src/hex.js';
import { describeKeyCount, explainKeyCount } from '../../scanner/src/keycount.js';
import { migrationPlan, pqAccountNote, type PlanItem } from '../../scanner/src/migrate.js';
import { NETWORKS, type NetworkConfig } from '../../scanner/src/network.js';
import { checkVerdict, readAttestation, verdictName, type AttestationRead } from '../../scanner/src/registry.js';
import { parseSubject, scanAsset } from '../../scanner/src/scan.js';
import { buildTrees, CAPABILITY_ORDER, type TreeNode } from '../../scanner/src/tree.js';
import type { Capability, Forgeable, KeyCount, Report, SacAdminSummary, Verdict } from '../../scanner/src/types.js';
import type { LockState } from './lock.js';
import { EXAMPLES, EXPLORER, MAX_AGE_LEDGERS, REGISTRY_ID, SCANNER_ID } from './config.js';

/** Committed mainnet results, put in at build time by vite.config.ts. */
declare const __BOARD__: { scanned: string; assets: { subject: string; min: number | null; max: number | null }[] };

let net: NetworkConfig = NETWORKS.mainnet;

/** Builds DOM with textContent only: nothing read from chain is parsed as HTML. */
function h(tag: string, attrs: Record<string, string> = {}, ...children: (Node | string | null | undefined)[]): HTMLElement {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children) if (c !== null && c !== undefined) el.append(c);
  return el;
}

const short = (id: string) => (id.length > 12 ? `${id.slice(0, 5)}…${id.slice(-4)}` : id);

function idLink(id: string): HTMLElement {
  const kind = id.startsWith('C') ? 'contract' : 'account';
  return h('a', { href: `${EXPLORER[net.name]}/${kind}/${id}`, title: id, target: '_blank', rel: 'noopener' }, short(id));
}

const CAPABILITY_LABEL: Record<Capability, string> = {
  take_over_issuer: 'Take over the issuer account',
  mint: 'Mint new supply',
  freeze: 'Freeze holders',
  clawback: 'Claw back balances',
  change_sac_admin: 'Replace the SAC admin',
};

const FORGEABLE_LABEL: Record<Forgeable, string> = {
  yes: 'quantum-forgeable',
  unknown: 'not fully traced',
  no: 'closed',
};

const VERDICT_TEXT: Record<Verdict, string> = {
  EXPOSED: 'At least one capability can be exercised with keys a quantum computer could forge.',
  UNKNOWN: 'Nothing forgeable was found, but part of the authority could not be fully traced, so it is not called SAFE.',
  SAFE: 'Every route needs a key that Shor’s algorithm cannot forge.',
};

function badge(f: Forgeable): HTMLElement {
  return h('span', { class: `badge f-${f}` }, FORGEABLE_LABEL[f]);
}

/** Under the hero's number: why it is that number, which keys would do, and the other powers. */
function renderKeyCount(report: Report): HTMLElement | null {
  const mint = report.keyCounts.mint;
  if (!mint) return null;
  const others = CAPABILITY_ORDER.filter((c) => c !== 'mint').flatMap((c) => {
    const k = report.keyCounts[c];
    return k ? [h('dt', {}, CAPABILITY_LABEL[c]), h('dd', {}, describeKeyCount(k))] : [];
  });
  const keyLabel = (k: string) => (/^G[A-Z2-7]{55}$/.test(k) ? idLink(k) : h('code', { title: k }, `${k.slice(0, 12)}…`));
  return h(
    'section',
    { class: 'keycount' },
    h('h2', {}, explainKeyCount(mint)),
    mint.keys.length > 0 ? h('p', { class: 'muted' }, 'For example: ', ...mint.keys.flatMap((k, i) => (i ? [', ', keyLabel(k)] : [keyLabel(k)]))) : null,
    h('dl', {}, ...others),
    h('p', { class: 'muted small' }, 'Counts on-chain signing keys. An issuer may split one key among several people off chain (MPC or hardware custody), which nobody can see from the ledger.'),
  );
}

function renderNode(node: TreeNode): HTMLElement {
  const li = h('li', {}, h('span', { class: 'step' }, node.label));
  for (const o of node.outcomes) li.append(h('div', { class: 'outcome' }, badge(o.forgeable), ' ', h('span', { class: 'reason' }, o.reason)));
  if (node.children.length > 0) li.append(h('ul', {}, ...node.children.map(renderNode)));
  return li;
}

function describeAdmin(a: SacAdminSummary): (Node | string)[] {
  switch (a.kind) {
    case 'none':
      return ['No SAC deployed: only the classic issuer path exists.'];
    case 'account':
      return ['Account ', idLink(a.id!), '.'];
    case 'managed':
      return ['Contract ', idLink(a.id!), `, traced as ${a.detail}.`];
    case 'smart_account':
      return ['Smart account ', idLink(a.id!), ` (${(a.detail ?? '').slice(0, 17)}…), rules traced.`];
    case 'contract':
      return ['Contract ', idLink(a.id!), `: ${a.detail ?? 'not traced'}.`];
    case 'unreadable':
      return [`Could not be read: ${a.detail ?? 'unknown error'}.`];
  }
}

function renderAttestation(read: AttestationRead, report: Report): HTMLElement {
  const box = h('section', { class: 'attestation' }, h('h3', {}, 'On-chain attestation'));
  box.append(
    h(
      'p',
      { class: 'muted' },
      'Registry ',
      idLink(REGISTRY_ID),
      `, scanner ${SCANNER_ID.slice(0, 8)}… (ML-DSA-65 signature verified by the contract when it was recorded).`,
    ),
  );
  if (read.kind === 'unreadable') {
    box.append(h('p', {}, `Could not read the registry: ${read.reason}`));
    return box;
  }
  const att = read.kind === 'found' ? read.attestation : undefined;
  const check = checkVerdict(att, report.scannedLedger, MAX_AGE_LEDGERS);
  const checkName = verdictName(check) ?? `code ${check}`;
  if (!att) {
    box.append(h('p', {}, `No attestation from this scanner yet, so check() returns ${checkName} (${check}).`));
    return box;
  }
  const attested = verdictName(att.verdict) ?? `code ${att.verdict}`;
  const age = report.scannedLedger - att.scannedLedger;
  const dl = h(
    'dl',
    {},
    h('dt', {}, 'Attested verdict'),
    h('dd', {}, h('span', { class: `verdict-chip v-${attested}` }, attested)),
    h('dt', {}, 'Scanned at ledger'),
    h('dd', {}, `${att.scannedLedger} (${age} ledgers before this scan)`),
    h('dt', {}, `check(max_age ${MAX_AGE_LEDGERS})`),
    h('dd', {}, `${checkName} (${check})`, age > MAX_AGE_LEDGERS ? ': the attestation is older than max_age' : ''),
    h('dt', {}, 'Report hash'),
    h('dd', {}, h('code', {}, att.reportHash)),
  );
  box.append(dl);
  if (attested !== report.verdict) {
    box.append(h('p', { class: 'warn' }, `The live scan says ${report.verdict} but the attestation says ${attested}: authority changed since it was attested, or the scanner improved.`));
  }
  return box;
}

function renderPlan(plan: PlanItem[], network: string): HTMLElement {
  const section = h('section', { class: 'plan' }, h('h2', {}, 'Migration plan'));
  if (plan.length === 0) {
    section.append(h('p', { class: 'muted' }, 'Nothing to migrate: no open or untraced path.'));
    return section;
  }
  section.append(
    h('p', { class: 'muted' }, 'In order. A checklist to review, not a script: nothing here has been run against your asset. ', pqAccountNote(network)),
    h(
      'ol',
      {},
      ...plan.map((p) =>
        h(
          'li',
          {},
          h('strong', {}, p.title),
          ' ',
          h('span', { class: 'closes' }, `Closes: ${p.capabilities.map((c) => CAPABILITY_LABEL[c]).join('; ')}`),
          h('ul', { class: 'steps' }, ...p.steps.map((st) => h('li', {}, st))),
          ...p.cautions.map((c) => h('p', { class: 'caution' }, c)),
        ),
      ),
    ),
  );
  return section;
}

function renderReport(report: Report, attestation: AttestationRead | null): HTMLElement {
  const [code, issuer] = report.subject.split(':') as [string, string];
  const trees = buildTrees(report.findings);
  const plan = migrationPlan(report);
  const stepsFor = (c: Capability) => plan.flatMap((p, i) => (p.capabilities.includes(c) ? [i + 1] : []));
  const json = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const download = h('a', { href: URL.createObjectURL(json), download: `${code}-${issuer}.json` }, 'Download JSON report');

  return h(
    'div',
    {},
    renderKeyCount(report),
    h('h2', {}, 'And against a quantum computer?'),
    h(
      'div',
      { class: `verdict v-${report.verdict}` },
      h('span', { class: 'verdict-word' }, report.verdict),
      h('span', {}, VERDICT_TEXT[report.verdict]),
    ),
    h(
      'dl',
      { class: 'facts' },
      h('dt', {}, 'Asset'),
      h('dd', {}, `${code} issued by `, idLink(issuer)),
      h('dt', {}, 'SAC'),
      h('dd', {}, idLink(report.sacContractId)),
      h('dt', {}, 'SAC admin'),
      h('dd', {}, ...describeAdmin(report.sacAdmin)),
      h('dt', {}, 'Ledger'),
      h('dd', {}, `${report.scannedLedger} on ${report.network}`),
    ),
    h('h2', {}, 'Authority paths'),
    h('p', { class: 'muted' }, 'Each capability lists every route to it. A route is forgeable when every key it needs is quantum-vulnerable.'),
    ...trees.map((t) => {
      const d = h(
        'details',
        { class: `cap f-${t.forgeable}` },
        h('summary', {}, h('span', { class: 'cap-name' }, CAPABILITY_LABEL[t.capability]), ' ', badge(t.forgeable)),
        h('ul', { class: 'tree' }, ...t.roots.map(renderNode)),
        t.forgeable === 'no' || stepsFor(t.capability).length === 0
          ? null
          : h('p', { class: 'fix-ref' }, 'Closed by migration plan step ', stepsFor(t.capability).map((n) => `${n}`).join(', '), '.'),
      );
      if (t.forgeable !== 'no') d.setAttribute('open', '');
      return d;
    }),
    renderPlan(plan, report.network),
    attestation
      ? renderAttestation(attestation, report)
      : h('p', { class: 'muted' }, 'No on-chain attestation: the registry is deployed on testnet only.'),
    h('p', {}, download),
  );
}

const form = document.getElementById('scan-form') as HTMLFormElement;
const input = document.getElementById('subject') as HTMLInputElement;
const button = document.getElementById('scan-button') as HTMLButtonElement;
const status = document.getElementById('status')!;
const result = document.getElementById('result')!;

let run = 0;
async function scan(raw: string): Promise<void> {
  const mine = ++run;
  showBoard(false);
  const text = raw.trim();
  result.hidden = true;
  result.replaceChildren();
  let subject;
  try {
    subject = parseSubject(text);
  } catch (err) {
    status.textContent = err instanceof Error ? err.message : String(err);
    return;
  }
  const link = net.name === 'mainnet' ? `mainnet:${text}` : text;
  if (decodeURIComponent(location.hash.slice(1)) !== link) history.replaceState(null, '', `#${link}`);
  button.disabled = true;
  setHero(subject.code, null, 'Following every contract and key behind it…');
  heroNumber.classList.add('is-busy');
  setLock({ kind: 'busy' });
  scrollTo({ top: 0, behavior: calm.matches ? 'auto' : 'smooth' });
  status.textContent = `Scanning ${subject.code}… (issuer, SAC admin, and every contract and key behind it)`;
  try {
    const server = new rpc.Server(net.rpcUrl);
    const [report, attestation] = await Promise.all([
      scanAsset(subject, net),
      net.name === 'testnet' ? sha256Web(text).then((s) => readAttestation(server, REGISTRY_ID, fromHex(SCANNER_ID), s)) : null,
    ]);
    if (mine !== run) return;
    result.replaceChildren(renderReport(report, attestation));
    result.hidden = false;
    const mint = report.keyCounts.mint;
    setHero(subject.code, mint ?? null, `${mint ? readOn(mint) : 'Not known.'} Scanned just now on ${net.name}.`);
    status.textContent = '';
  } catch (err) {
    if (mine !== run) return;
    setHero(subject.code, null, 'No answer: the scan did not finish.');
    status.textContent = `Scan failed: ${err instanceof Error ? err.message : String(err)}. Check the issuer exists on ${net.name}.`;
  } finally {
    if (mine === run) button.disabled = false;
  }
}

const examples = document.getElementById('examples')!;
const picker = document.getElementById('network') as HTMLSelectElement;
const board = document.getElementById('board')!;

/** The board is the first screen on mainnet; once a scan starts, the short example list replaces it. */
function showBoard(on: boolean): void {
  board.hidden = !on;
  examples.hidden = on;
  document.getElementById('how')!.hidden = !on && net.name === 'mainnet';
}

const heroToken = document.getElementById('hero-token')!;
const heroNumber = document.getElementById('hero-number')!;
const heroCaption = document.getElementById('hero-caption')!;
const calm = matchMedia('(prefers-reduced-motion: reduce)');

/** The same rings drawn flat: the board's icons, and the hero where WebGL is missing or still loading. */
function flatRings(state: LockState): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 48 48');
  const circle = (r: number, attrs: Record<string, string>) => {
    const c = document.createElementNS(ns, 'circle');
    for (const [k, v] of Object.entries({ cx: '24', cy: '24', r: `${r}`, ...attrs })) c.setAttribute(k, v);
    svg.append(c);
  };
  if (state.kind === 'sealed') circle(20, { fill: 'currentColor' });
  else {
    circle(4.5, { class: 'coin' });
    const rings = state.kind === 'rings' ? Math.min(state.rings, 6) : 0;
    for (let i = 0; i < rings; i++) {
      const r = 22 - i * Math.min(5.5, 16 / rings);
      circle(r, { fill: 'none', stroke: 'currentColor', 'stroke-width': '2', ...(state.kind === 'rings' && state.broken ? { pathLength: '80', 'stroke-dasharray': '8 2' } : {}) });
    }
  }
  return svg;
}

const lockCanvas = document.getElementById('lock') as HTMLCanvasElement;
let lockState: LockState = { kind: 'unknown' };
let drawLock: ((s: LockState) => void) | null = null;
function setLock(state: LockState): void {
  lockState = state;
  document.getElementById('lock-flat')!.replaceChildren(flatRings(state));
  drawLock?.(state);
}
// Loaded after the page, so the question, the answer and the scan box never wait for 3D.
void import('./lock.js')
  .then(({ createLock }) => {
    drawLock = createLock(lockCanvas, () => calm.matches);
    drawLock(lockState);
    lockCanvas.parentElement!.classList.add('is-3d');
  })
  .catch(() => {});

/** The hero's question names a token and its number is the answer. `null` means there is no answer yet. */
function setHero(code: string, k: KeyCountRange | null, caption: string): void {
  // "No key can" is words, never a 0, which would read as "no key is needed".
  const none = k !== null && k.min === null && k.max === null;
  const text = k === null || (k.max === null && !none) ? '?' : none ? 'No key can' : `${k.max}`;
  const atMost = k !== null && k.max !== null && k.min !== k.max;
  heroToken.textContent = `${code}?`;
  heroCaption.textContent = caption;
  heroNumber.className = `hero-number${none ? ' is-words' : ''}${k !== null && k.max !== null && k.max <= 1 ? ' is-weak' : ''}`;
  const glyph = h('span', { class: 'glyph' }, atMost ? h('span', { class: 'at-most' }, '≤') : null, text);
  setLock(none ? { kind: 'sealed' } : k === null || k.max === null ? { kind: 'unknown' } : { kind: 'rings', rings: k.max, broken: atMost });
  const changed = heroNumber.textContent !== glyph.textContent;
  heroNumber.replaceChildren(glyph);
  if (changed && !calm.matches) {
    glyph.animate([{ transform: 'translateY(18%)', opacity: 0 }, { transform: 'none', opacity: 1 }], { duration: 260, easing: 'cubic-bezier(0.2, 0.8, 0.2, 1)' });
  }
}

type KeyCountRange = Pick<KeyCount, 'min' | 'max'>;
const words = (k: KeyCountRange) => describeKeyCount({ min: k.min, max: k.max, keys: [] });
/** Reads on from the hero's number: "1" + "stolen key is enough." */
const readOn = (k: KeyCountRange) =>
  k.max === null ? (k.min === null ? 'Every route is locked.' : 'Not known.') : `stolen key${k.max === 1 ? ' is' : 's are'} enough.${k.min === k.max ? '' : ' It could take fewer.'}`;
const day = new Date(`${__BOARD__.scanned}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/** Groups the committed results by how many keys it takes, fewest first. Pointing at a token puts it in the hero. */
function renderBoard(): void {
  document.getElementById('board-title')!.textContent = `${__BOARD__.assets.length} mainnet tokens, scanned ${day}`;
  const groups = new Map<number, typeof __BOARD__.assets>();
  for (const a of __BOARD__.assets) {
    // "No key can" goes last, and a result with no number is left out.
    if (a.max === null && a.min !== null) continue;
    const n = a.max ?? Infinity;
    groups.set(n, [...(groups.get(n) ?? []), a]);
  }
  document.getElementById('groups')!.replaceChildren(
    ...[...groups].sort(([a], [b]) => a - b).map(([n, assets]) =>
      h(
        'div',
        { class: `group${n <= 1 ? ' is-weak' : ''}` },
        h('h3', {}, flatRings(n === Infinity ? { kind: 'sealed' } : { kind: 'rings', rings: n, broken: false }), n === Infinity ? 'No key can' : `${n} key${n === 1 ? '' : 's'}`),
        ...assets.sort((a, b) => a.subject.localeCompare(b.subject)).map((a) => {
          const code = a.subject.split(':')[0]!;
          const b = h(
            'button',
            { type: 'button', class: 'token', 'aria-label': `Scan ${code}: ${words(a)}` },
            h('span', {}, code),
            a.min !== a.max ? h('span', { class: 'at-most' }, '≤') : null,
          );
          const show = () => setHero(code, a, `${readOn(a)} Click to scan it live.`);
          // Touch has no pointing: a tap goes straight to the scan.
          b.addEventListener('pointerenter', (e) => e.pointerType === 'mouse' && show());
          b.addEventListener('focus', () => b.matches(':focus-visible') && show());
          b.addEventListener('click', () => {
            input.value = a.subject;
            void scan(a.subject);
          });
          return b;
        }),
      ),
    ),
  );
}

/** What the hero says before any scan: the first one-key token on mainnet, or nothing on testnet. */
function resetHero(): void {
  const first = __BOARD__.assets.filter((a) => a.max !== null).sort((a, b) => a.max! - b.max! || a.subject.localeCompare(b.subject))[0];
  if (net.name === 'mainnet' && first) setHero(first.subject.split(':')[0]!, first, `${readOn(first)} Scanned ${day}.`);
  else setHero('this token', null, 'Scan an asset to find out.');
}
function setNetwork(name: NetworkConfig['name']): void {
  net = NETWORKS[name];
  picker.value = name;
  input.placeholder = EXAMPLES[name][0]!.subject;
  examples.replaceChildren('Try: ');
  for (const ex of EXAMPLES[name]) {
    const b = h('button', { type: 'button', class: 'example' }, ex.label);
    b.addEventListener('click', () => {
      input.value = ex.subject;
      void scan(ex.subject);
    });
    examples.append(b, ' ');
  }
}
renderBoard();
setNetwork('mainnet');
showBoard(true);
resetHero();
picker.addEventListener('change', () => {
  run++; // drop any scan still running on the other network
  button.disabled = false;
  result.hidden = true;
  status.textContent = '';
  setNetwork(picker.value === 'testnet' ? 'testnet' : 'mainnet');
  showBoard(net.name === 'mainnet');
  resetHero();
});

form.addEventListener('submit', (e) => {
  e.preventDefault();
  void scan(input.value);
});

// #mainnet:CODE:ISSUER, or #CODE:ISSUER for testnet, scans on load and when only the hash changes.
function scanFromHash(): void {
  const hash = decodeURIComponent(location.hash.slice(1));
  const name = hash.startsWith('mainnet:') ? 'mainnet' : 'testnet';
  const fromHash = hash.replace(/^mainnet:/, '');
  if (fromHash && (fromHash !== input.value.trim() || name !== net.name)) {
    setNetwork(name);
    input.value = fromHash;
    void scan(fromHash);
  }
}
window.addEventListener('hashchange', scanFromHash);
scanFromHash();
