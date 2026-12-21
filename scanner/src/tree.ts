/**
 * Turns a report's flat findings into one tree per capability, merging the
 * steps that findings share (e.g. several routes through the same admin
 * contract). Pure, so the web page and tests use the same code.
 */
import type { Capability, Finding, Forgeable } from './types.js';

export interface Outcome {
  forgeable: Forgeable;
  reason: string;
}

export interface TreeNode {
  label: string;
  children: TreeNode[];
  /** Set on the last step of each finding that ends here. */
  outcomes: Outcome[];
}

export interface CapabilityTree {
  capability: Capability;
  /** yes if any path is forgeable, else unknown if any is unknown, else no. */
  forgeable: Forgeable;
  roots: TreeNode[];
}

export const CAPABILITY_ORDER: Capability[] = ['take_over_issuer', 'mint', 'freeze', 'clawback', 'change_sac_admin'];

export function combine(values: Forgeable[]): Forgeable {
  if (values.includes('yes')) return 'yes';
  if (values.includes('unknown')) return 'unknown';
  return 'no';
}

function child(list: TreeNode[], label: string): TreeNode {
  let node = list.find((n) => n.label === label);
  if (!node) {
    node = { label, children: [], outcomes: [] };
    list.push(node);
  }
  return node;
}

export function buildTrees(findings: Finding[]): CapabilityTree[] {
  const trees: CapabilityTree[] = [];
  for (const capability of CAPABILITY_ORDER) {
    const mine = findings.filter((f) => f.capability === capability);
    if (mine.length === 0) continue;
    const roots: TreeNode[] = [];
    for (const f of mine) {
      const steps = f.path.length > 0 ? f.path : ['(no path recorded)'];
      let level = roots;
      let node: TreeNode | undefined;
      for (const step of steps) {
        node = child(level, step);
        level = node.children;
      }
      node!.outcomes.push({ forgeable: f.forgeable, reason: f.reason });
    }
    trees.push({ capability, forgeable: combine(mine.map((f) => f.forgeable)), roots });
  }
  return trees;
}
