import type { PolicyDocument, PolicyRule } from './types.js';

export type PolicyPackId = 'coding-agent' | 'devops' | 'fintech' | 'database';

export interface PolicyPack {
  id: PolicyPackId;
  name: string;
  description: string;
  tags: string[];
  rules: PolicyRule[];
}

export const POLICY_PACKS: readonly PolicyPack[] = [
  {
    id: 'coding-agent',
    name: 'Coding Agent Guardrails',
    description: 'Protects against destructive shell deletes, force pushes, remote script piping, and secret file access.',
    tags: ['shell', 'git', 'secrets'],
    rules: [
      {
        id: 'pack-coding-deny-remote-pipe',
        name: 'Block remote script pipe to shell',
        description: 'Denies downloading and piping remote scripts directly into a shell interpreter.',
        tags: ['coding-agent', 'security'],
        match: {
          tool: '*bash*',
          command: { tools: ['curl', 'wget'], intents: ['network', 'exec'] }
        },
        effect: 'DENY'
      },
      {
        id: 'pack-coding-critical-sensitive-paths',
        name: 'Gate access to sensitive credential paths',
        description: 'Requires human approval whenever a shell command touches .env, SSH keys, or credential files.',
        tags: ['coding-agent', 'secrets'],
        match: {
          tool: '*bash*',
          command: { sensitive: true }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        ttlSeconds: 300
      },
      {
        id: 'pack-coding-high-git-force',
        name: 'Gate destructive git push',
        description: 'Requires approval for git push with --force or -f.',
        tags: ['coding-agent', 'git'],
        match: {
          tool: '*bash*',
          command: { tools: ['git'], subcommands: ['push'], flags: ['--force', '-f', '--force-with-lease'] }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'HIGH',
        ttlSeconds: 300
      },
      {
        id: 'pack-coding-high-fs-delete',
        name: 'Gate recursive shell deletions',
        description: 'Requires approval for destructive delete commands such as rm -rf.',
        tags: ['coding-agent', 'filesystem'],
        match: {
          tool: '*bash*',
          command: { intents: ['delete'], flags: ['-rf', '-fr', '--recursive', '-r'] }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'HIGH',
        ttlSeconds: 300
      }
    ]
  },
  {
    id: 'devops',
    name: 'DevOps & Cloud Infra',
    description: 'Gates production Terraform/Kubernetes changes, cluster deletions, and IAM/cloud mutations.',
    tags: ['terraform', 'kubernetes', 'aws', 'prod'],
    rules: [
      {
        id: 'pack-devops-critical-tf-destroy',
        name: 'Gate Terraform destroy',
        description: 'Requires approval before running terraform destroy.',
        tags: ['devops', 'terraform'],
        match: {
          tool: '*bash*',
          command: { tools: ['terraform', 'tofu'], subcommands: ['destroy'] }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        ttlSeconds: 600
      },
      {
        id: 'pack-devops-high-k8s-delete',
        name: 'Gate kubectl delete',
        description: 'Requires approval for kubectl delete operations.',
        tags: ['devops', 'kubernetes'],
        match: {
          tool: '*bash*',
          command: { tools: ['kubectl'], subcommands: ['delete'] }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'HIGH',
        ttlSeconds: 300
      },
      {
        id: 'pack-devops-critical-prod-deploy',
        name: 'Gate production deployments',
        description: 'Requires approval for deploy tools targeting prod.',
        tags: ['devops', 'prod'],
        match: {
          tool: 'deploy.*',
          environments: ['prod', 'production']
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        ttlSeconds: 600
      }
    ]
  },
  {
    id: 'fintech',
    name: 'Fintech & Payments',
    description: 'Protects Stripe/payment refunds, payouts, and webhook configuration changes.',
    tags: ['stripe', 'payments', 'refunds'],
    rules: [
      {
        id: 'pack-fintech-high-refund',
        name: 'Gate refunds over 50',
        description: 'Requires approval for refunds with amount greater than 50.',
        tags: ['fintech', 'stripe'],
        match: {
          tool: 'stripe.refund*',
          args: { amount: { gt: 50 } }
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'HIGH',
        ttlSeconds: 300
      },
      {
        id: 'pack-fintech-critical-payout',
        name: 'Gate payouts and transfers',
        description: 'Requires approval for all payout or transfer tool calls.',
        tags: ['fintech', 'payouts'],
        match: {
          tool: '*.payout*'
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        ttlSeconds: 600
      },
      {
        id: 'pack-fintech-medium-webhook',
        name: 'Gate payment webhook mutations',
        description: 'Requires approval when modifying payment webhook endpoints.',
        tags: ['fintech', 'webhooks'],
        match: {
          tool: 'stripe.webhook*'
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'MEDIUM',
        ttlSeconds: 300
      }
    ]
  },
  {
    id: 'database',
    name: 'Database Safety',
    description: 'Prevents accidental DROP/TRUNCATE and gates production SQL writes.',
    tags: ['sql', 'postgres', 'mysql'],
    rules: [
      {
        id: 'pack-db-deny-drop-truncate',
        name: 'Block DROP and TRUNCATE SQL statements',
        description: 'Blocks DROP TABLE/DATABASE and TRUNCATE statements in SQL tools.',
        tags: ['database', 'sql'],
        match: {
          tool: 'sql.*',
          args: { query: { regex: '(?i)\\b(DROP|TRUNCATE)\\b' } }
        },
        effect: 'DENY'
      },
      {
        id: 'pack-db-critical-prod-write',
        name: 'Gate production SQL writes',
        description: 'Requires approval for SQL write/execute calls in production.',
        tags: ['database', 'prod'],
        match: {
          tool: 'sql.*',
          environments: ['prod', 'production']
        },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        ttlSeconds: 300
      }
    ]
  }
];

export function getPolicyPack(id: string): PolicyPack | undefined {
  return POLICY_PACKS.find((p) => p.id === id);
}

/**
 * Merge a curated PolicyPack into an existing PolicyDocument without
 * duplicating rule IDs. In `observe` mode, enforcement rules are
 * downgraded to `OBSERVE` for risk-free Shadow Mode onboarding.
 */
export function applyPolicyPack(
  policy: PolicyDocument,
  packId: PolicyPackId,
  options: { mode?: 'observe' | 'enforce' } = {}
): { policy: PolicyDocument; addedRuleIds: string[]; skippedRuleIds: string[] } {
  const pack = getPolicyPack(packId);
  if (!pack) {
    throw new Error(`Unknown policy pack: ${packId}`);
  }
  const mode = options.mode ?? 'enforce';
  const existingIds = new Set(policy.rules.map((r) => r.id));
  const addedRuleIds: string[] = [];
  const skippedRuleIds: string[] = [];
  const newRules: PolicyRule[] = [...policy.rules];

  for (const rule of pack.rules) {
    if (existingIds.has(rule.id)) {
      skippedRuleIds.push(rule.id);
      continue;
    }
    const materialized: PolicyRule =
      mode === 'observe'
        ? {
            id: rule.id,
            ...(rule.name ? { name: rule.name } : {}),
            ...(rule.description ? { description: rule.description } : {}),
            ...(rule.tags ? { tags: rule.tags } : {}),
            match: rule.match,
            effect: 'OBSERVE'
          }
        : { ...rule };
    newRules.push(materialized);
    existingIds.add(rule.id);
    addedRuleIds.push(rule.id);
  }

  return {
    policy: {
      ...policy,
      rules: newRules
    },
    addedRuleIds,
    skippedRuleIds
  };
}
