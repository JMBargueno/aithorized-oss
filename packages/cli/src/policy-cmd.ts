import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  POLICY_PACKS,
  applyPolicyPack,
  explainEvaluation,
  getPolicyPack,
  loadPolicyYaml,
  parsePolicyJson,
  type EffectivePolicy,
  type PolicyDocument,
  type PolicyPackId
} from '@aithorized/core/policy';

export interface PolicyTestOptions {
  tool: string;
  argsJson?: string | undefined;
  command?: string | undefined;
  policyPath?: string | undefined;
  environment?: string | undefined;
  agentId?: string | undefined;
  json?: boolean | undefined;
}

export function loadPolicyFile(path?: string): PolicyDocument {
  if (!path) {
    return {
      version: 1,
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: []
    };
  }
  const raw = readFileSync(path, 'utf8');
  if (path.endsWith('.json')) {
    return parsePolicyJson(JSON.parse(raw));
  }
  return loadPolicyYaml(raw);
}

export function runPolicyTest(options: PolicyTestOptions, log: (line: string) => void): number {
  const doc = loadPolicyFile(options.policyPath);
  const effective: EffectivePolicy = {
    ...doc,
    autoRules: doc.autoRules ?? []
  };
  let parsedArgs: Record<string, unknown> = {};
  if (options.argsJson) {
    const raw = JSON.parse(options.argsJson) as unknown;
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('--args must be a JSON object');
    }
    parsedArgs = raw as Record<string, unknown>;
  }
  if (options.command) {
    parsedArgs = { ...parsedArgs, command: options.command };
  }

  const explanation = explainEvaluation(effective, {
    tool: options.tool,
    args: parsedArgs,
    ...(options.environment ? { environment: options.environment } : {}),
    ...(options.agentId ? { agentId: options.agentId } : {}),
    nowMs: Date.now()
  });

  if (options.json) {
    log(JSON.stringify(explanation, null, 2));
    return 0;
  }

  log(`Effect: ${explanation.result.effect} (${explanation.result.reason})`);
  if (explanation.result.ruleId) log(`Matched rule: ${explanation.result.ruleId}`);
  if (explanation.result.riskLevel) log(`Risk: ${explanation.result.riskLevel}`);
  if (explanation.commandAnalysis) {
    const tools = explanation.commandAnalysis.tools.map((t) => (t.subcommand ? `${t.name} ${t.subcommand}` : t.name));
    log(`Command tools: ${tools.join(', ') || '(none)'}`);
    log(`Command intents: ${explanation.commandAnalysis.intents.join(', ') || '(none)'}`);
    if (explanation.commandAnalysis.hasSensitiveTarget) {
      log('Sensitive target detected: true');
    }
  }
  for (const trace of explanation.traces) {
    const mark = trace.matched ? '[MATCH]' : '[SKIP ]';
    log(`  ${mark} ${trace.ruleId} (${trace.effect}) — ${trace.reason}`);
  }
  return 0;
}

export function runPacksList(json: boolean, log: (line: string) => void): number {
  if (json) {
    log(JSON.stringify(POLICY_PACKS, null, 2));
    return 0;
  }
  for (const pack of POLICY_PACKS) {
    log(`${pack.id.padEnd(14)} ${pack.name} (${pack.rules.length} rules) — ${pack.description}`);
  }
  return 0;
}

export function runPacksApply(
  options: {
    packId: string;
    policyPath: string;
    mode?: 'observe' | 'enforce' | undefined;
    dryRun?: boolean | undefined;
    json?: boolean | undefined;
  },
  log: (line: string) => void
): number {
  const pack = getPolicyPack(options.packId);
  if (!pack) {
    throw new Error(`Unknown policy pack "${options.packId}". Available: ${POLICY_PACKS.map((p) => p.id).join(', ')}`);
  }
  const baseDoc: PolicyDocument = existsSync(options.policyPath)
    ? loadPolicyFile(options.policyPath)
    : { version: 1, defaults: { unmatched: 'ALLOW', ttlSeconds: 300 }, rules: [] };

  const applied = applyPolicyPack(baseDoc, pack.id as PolicyPackId, {
    mode: options.mode ?? 'enforce'
  });

  if (!options.dryRun) {
    writeFileSync(options.policyPath, `${JSON.stringify(applied.policy, null, 2)}\n`, 'utf8');
  }

  if (options.json) {
    log(JSON.stringify(applied, null, 2));
    return 0;
  }
  log(`Pack "${pack.id}" (${options.mode ?? 'enforce'}): added ${applied.addedRuleIds.length} rules, skipped ${applied.skippedRuleIds.length}`);
  return 0;
}
