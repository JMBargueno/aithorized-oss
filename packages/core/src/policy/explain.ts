import { analyzeCommand, type CommandAnalysis } from './command-analyzer.js';
import { evaluatePolicy } from './evaluate.js';
import { isOpaqueCommandInput, ruleMatches, toolMatches } from './match.js';
import type {
  EffectivePolicy,
  Effect,
  EvalFlags,
  EvalInput,
  EvalResult,
  RuleMatch
} from './types.js';

export interface RuleEvaluationTrace {
  ruleId: string;
  name?: string;
  effect: Effect;
  matched: boolean;
  reason: string;
}

export interface ExplainResult {
  result: EvalResult;
  commandAnalysis?: CommandAnalysis;
  traces: RuleEvaluationTrace[];
  autoRuleMatched?: string;
}

export interface SimulationSample {
  id?: string;
  input: EvalInput;
  flags?: EvalFlags;
}

export interface SimulationTransitionSample {
  id?: string;
  tool: string;
  fromRuleId?: string;
  toRuleId?: string;
}

export interface SimulationTransition {
  from: Effect;
  to: Effect;
  count: number;
  samples: SimulationTransitionSample[];
}

export interface SimulationSummary {
  total: number;
  unchanged: number;
  changed: number;
  transitions: SimulationTransition[];
  byNewEffect: Record<Effect, number>;
}

function extractCommandText(args?: Record<string, unknown>): string | undefined {
  if (!args) return undefined;
  for (const key of ['command', 'cmd', 'script']) {
    const val = args[key];
    if (typeof val === 'string' && val.trim().length > 0) return val;
  }
  return undefined;
}

function diagnoseNoMatch(match: RuleMatch, input: EvalInput, strictAllow: boolean): string {
  if (!toolMatches(match.tool, input.tool)) {
    return `tool "${input.tool}" does not match glob "${match.tool}"`;
  }
  if (match.agentIds && match.agentIds.length > 0) {
    if (!input.agentId || !match.agentIds.some((g) => toolMatches(g, input.agentId!))) {
      return `agentId "${input.agentId ?? '(none)'}" not in [${match.agentIds.join(', ')}]`;
    }
  }
  if (match.environments && match.environments.length > 0) {
    if (!input.environment || !match.environments.includes(input.environment)) {
      return `environment "${input.environment ?? '(none)'}" not in [${match.environments.join(', ')}]`;
    }
  }
  if (strictAllow && isOpaqueCommandInput(input.args)) {
    return 'opaque command input cannot be auto-allowed by strict ALLOW rule';
  }
  if (match.command) {
    return 'command structure (tools/subcommands/intents/paths/flags) did not match';
  }
  if (match.args) {
    return 'argument predicates did not match';
  }
  return 'rule conditions did not match';
}

/**
 * Pure policy explanation helper for Policy Playground and CLI `policy test`.
 * Evaluates the policy deterministically and returns a per-rule trace plus
 * structured command analysis when a shell command is present.
 */
export function explainEvaluation(
  policy: EffectivePolicy,
  input: EvalInput,
  flags: EvalFlags = {}
): ExplainResult {
  const result = evaluatePolicy(policy, input, flags);
  const cmdText = extractCommandText(input.args);
  const commandAnalysis = cmdText ? analyzeCommand(cmdText) : undefined;

  const traces: RuleEvaluationTrace[] = [];
  const order: Effect[] = ['DENY', 'REQUIRE_APPROVAL', 'OBSERVE', 'ALLOW'];

  for (const phaseEffect of order) {
    for (const rule of policy.rules) {
      if (rule.effect !== phaseEffect) continue;
      const strictAllow = phaseEffect === 'ALLOW';
      const matched = ruleMatches(rule.match, input, strictAllow ? { strictAllow: true } : undefined);
      traces.push({
        ruleId: rule.id,
        ...(rule.name ? { name: rule.name } : {}),
        effect: rule.effect,
        matched,
        reason: matched
          ? result.ruleId === rule.id
            ? `matched and selected (${result.reason})`
            : 'matched, shadowed by higher-precedence rule'
          : diagnoseNoMatch(rule.match, input, strictAllow)
      });
    }
  }

  return {
    result,
    ...(commandAnalysis ? { commandAnalysis } : {}),
    traces,
    ...(result.autoRuleId ? { autoRuleMatched: result.autoRuleId } : {})
  };
}

/**
 * Compare two policies over a batch of historical or synthetic samples
 * ("What-If Replay"). Pure and side-effect free.
 */
export function simulatePolicy(
  currentPolicy: EffectivePolicy,
  candidatePolicy: EffectivePolicy,
  samples: SimulationSample[],
  maxSamplesPerTransition = 5
): SimulationSummary {
  const byNewEffect: Record<Effect, number> = {
    ALLOW: 0,
    OBSERVE: 0,
    REQUIRE_APPROVAL: 0,
    DENY: 0
  };
  const transitionMap = new Map<string, SimulationTransition>();
  let unchanged = 0;
  let changed = 0;

  for (const sample of samples) {
    const prev = evaluatePolicy(currentPolicy, sample.input, sample.flags);
    const next = evaluatePolicy(candidatePolicy, sample.input, sample.flags);
    byNewEffect[next.effect] += 1;

    if (prev.effect === next.effect) {
      unchanged += 1;
    } else {
      changed += 1;
    }

    const key = `${prev.effect}->${next.effect}`;
    let entry = transitionMap.get(key);
    if (!entry) {
      entry = { from: prev.effect, to: next.effect, count: 0, samples: [] };
      transitionMap.set(key, entry);
    }
    entry.count += 1;
    if (entry.samples.length < maxSamplesPerTransition) {
      entry.samples.push({
        ...(sample.id ? { id: sample.id } : {}),
        tool: sample.input.tool,
        ...(prev.ruleId ? { fromRuleId: prev.ruleId } : {}),
        ...(next.ruleId ? { toRuleId: next.ruleId } : {})
      });
    }
  }

  const transitions = Array.from(transitionMap.values()).sort((a, b) => b.count - a.count);

  return {
    total: samples.length,
    unchanged,
    changed,
    transitions,
    byNewEffect
  };
}
