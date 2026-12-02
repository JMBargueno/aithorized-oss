import { PolicyError } from '../errors.js';
import { jcs } from '../crypto/jcs.js';
import { analyzeCommand } from './command-analyzer.js';
import type { ArgPredicate, CommandMatch, RuleMatch, EvalInput } from './types.js';

/**
 * Deterministic matching (docs/02 section 3.4, FR-3.1).
 * Pure functions, no side effects, no randomness.
 */

const globCache = new Map<string, RegExp>();
const regexCache = new Map<string, RegExp>();

function escapeRegExp(ch: string): string {
  return /[.*+?^${}()|[\]\\]/.test(ch) ? '\\' + ch : ch;
}

/**
 * Compile a policy regex predicate. The spec (docs/02 section 3.4)
 * uses PCRE-style inline flags, e.g. `(?i)\bdrop\b`; JavaScript has no
 * inline flags, so a leading `(?ims...)` group is converted to the
 * equivalent RegExp flags (i = case-insensitive, m = multiline,
 * s = dotAll). The unicode flag is always set. Throws on an invalid
 * pattern.
 */
export function compilePolicyRegex(pattern: string): RegExp {
  const cached = regexCache.get(pattern);
  if (cached) return cached;
  let body = pattern;
  let flags = 'u';
  const inline = body.match(/^\(\?([ims]+)\)/);
  if (inline) {
    body = body.slice(inline[0].length);
    const inlines = inline[1];
    if (inlines) {
      for (const f of inlines) {
        if (f === 'i') flags += 'i';
        else if (f === 'm') flags += 'm';
        else if (f === 's') flags += 's';
      }
    }
  }
  const re = new RegExp(body, flags);
  regexCache.set(pattern, re);
  return re;
}

/**
 * Tool-name glob. `*` matches any run of characters (including `.`),
 * `?` matches exactly one character. "sql.*" matches "sql.execute".
 */
export function toolMatches(pattern: string, tool: string): boolean {
  let re = globCache.get(pattern);
  if (!re) {
    let body = '';
    for (const ch of pattern) {
      if (ch === '*') body += '.*';
      else if (ch === '?') body += '.';
      else body += escapeRegExp(ch);
    }
    re = new RegExp(`^${body}$`);
    globCache.set(pattern, re);
  }
  return re.test(tool);
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  try {
    return jcs(a) === jcs(b);
  } catch {
    return false;
  }
}

/**
 * Evaluate one argument predicate against a value. Every defined
 * condition must hold (AND). A non-matching value simply fails the
 * predicate; invalid configuration (bad regex) throws PolicyError.
 */
export function argMatches(predicate: ArgPredicate, value: unknown, depth = 0): boolean {
  if (depth > 8) return false;
  if (predicate.eq !== undefined && !deepEqual(value, predicate.eq)) return false;

  if (typeof predicate.gt === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value) || !(value > predicate.gt)) return false;
  }
  if (typeof predicate.gte === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value) || !(value >= predicate.gte)) return false;
  }
  if (typeof predicate.lt === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value) || !(value < predicate.lt)) return false;
  }
  if (typeof predicate.lte === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value) || !(value <= predicate.lte)) return false;
  }

  if (typeof predicate.regex === 'string') {
    if (typeof value !== 'string') return false;
    let re: RegExp;
    try {
      re = compilePolicyRegex(predicate.regex);
    } catch {
      throw new PolicyError('POLICY_INVALID', `invalid regex in predicate: ${predicate.regex}`);
    }
    if (!re.test(value)) return false;
  }

  if (typeof predicate.notRegex === 'string') {
    let re: RegExp;
    try {
      re = compilePolicyRegex(predicate.notRegex);
    } catch {
      throw new PolicyError('POLICY_INVALID', `invalid notRegex in predicate: ${predicate.notRegex}`);
    }
    if (typeof value === 'string' && re.test(value)) return false;
  }

  if (typeof predicate.glob === 'string') {
    if (typeof value !== 'string' || !toolMatches(predicate.glob, value)) return false;
  }

  if (typeof predicate.notGlob === 'string') {
    // notGlob excludes string values matching the glob; other types pass.
    if (typeof value === 'string' && toolMatches(predicate.notGlob, value)) return false;
  }

  if (predicate.containsAll && predicate.containsAll.length > 0) {
    if (typeof value !== 'string') return false;
    for (const needle of predicate.containsAll) {
      if (needle.includes('*') || needle.includes('?')) {
        if (!toolMatches(needle, value)) return false;
      } else if (!value.includes(needle)) {
        return false;
      }
    }
  }

  if (predicate.allOf && predicate.allOf.length > 0) {
    for (const sub of predicate.allOf) {
      if (!argMatches(sub, value, depth + 1)) return false;
    }
  }

  return true;
}

/** Resolve exact key first, then dot-notation nested path (e.g. "headers.host"). */
export function resolveArgPath(args: Record<string, unknown>, key: string): { found: boolean; value: unknown } {
  if (key in args) return { found: true, value: args[key] };
  if (!key.includes('.')) return { found: false, value: undefined };

  const parts = key.split('.');
  let cur: unknown = args;
  for (const part of parts) {
    if (!part || cur === null || typeof cur !== 'object' || Array.isArray(cur)) {
      return { found: false, value: undefined };
    }
    const record = cur as Record<string, unknown>;
    if (!(part in record)) return { found: false, value: undefined };
    cur = record[part];
  }
  return { found: true, value: cur };
}

function extractCommandText(args: Record<string, unknown>): string | null {
  for (const key of ['command', 'cmd', 'script']) {
    const v = args[key];
    if (typeof v === 'string' && v.trim().length > 0) return v;
  }
  for (const [k, v] of Object.entries(args)) {
    const lk = k.toLowerCase();
    if ((lk === 'command' || lk === 'cmd' || lk === 'script') && typeof v === 'string' && v.trim().length > 0) {
      return v;
    }
  }
  return null;
}

function anyGlobMatches(patterns: string[], candidates: string[]): boolean {
  for (const cand of candidates) {
    for (const pat of patterns) {
      if (toolMatches(pat, cand)) return true;
    }
  }
  return false;
}

/** Evaluate structured shell command matching using `analyzeCommand()`. */
export function commandMatches(cmdMatch: CommandMatch, args: Record<string, unknown>): boolean {
  const cmdText = extractCommandText(args);
  if (!cmdText) return false;
  const analysis = analyzeCommand(cmdText);

  if (cmdMatch.tools && cmdMatch.tools.length > 0) {
    const names = analysis.tools.map((t) => t.name);
    if (!anyGlobMatches(cmdMatch.tools, names)) return false;
  }

  if (cmdMatch.subcommands && cmdMatch.subcommands.length > 0) {
    const subs = analysis.tools.map((t) => t.subcommand).filter((s): s is string => typeof s === 'string');
    if (!anyGlobMatches(cmdMatch.subcommands, subs)) return false;
  }

  if (cmdMatch.intents && cmdMatch.intents.length > 0) {
    if (!cmdMatch.intents.some((intent) => analysis.intents.includes(intent))) return false;
  }

  const allPaths = [...analysis.paths.map((p) => p.path), ...analysis.files.map((f) => f.path)];
  if (cmdMatch.paths && cmdMatch.paths.length > 0) {
    if (!anyGlobMatches(cmdMatch.paths, allPaths)) return false;
  }
  if (cmdMatch.excludePaths && cmdMatch.excludePaths.length > 0) {
    if (anyGlobMatches(cmdMatch.excludePaths, allPaths)) return false;
  }

  if (cmdMatch.urls && cmdMatch.urls.length > 0) {
    const urlTargets = [...analysis.urls, ...analysis.urlHosts];
    if (!anyGlobMatches(cmdMatch.urls, urlTargets)) return false;
  }

  if (cmdMatch.flags && cmdMatch.flags.length > 0) {
    if (!anyGlobMatches(cmdMatch.flags, analysis.flags)) return false;
  }
  if (cmdMatch.excludeFlags && cmdMatch.excludeFlags.length > 0) {
    if (anyGlobMatches(cmdMatch.excludeFlags, analysis.flags)) return false;
  }

  if (cmdMatch.sensitive !== undefined) {
    if (analysis.hasSensitiveTarget !== cmdMatch.sensitive) return false;
  }

  return true;
}

/**
 * A rule matches when its tool glob matches, optional agentIds/environments
 * scopes match, every argument predicate holds, and optional structured
 * command matching holds. A predicate referencing an absent argument fails
 * the rule.
 */
export function ruleMatches(match: RuleMatch, input: EvalInput): boolean {
  if (!toolMatches(match.tool, input.tool)) return false;

  if (match.agentIds && match.agentIds.length > 0) {
    if (!input.agentId || !anyGlobMatches(match.agentIds, [input.agentId])) return false;
  }

  if (match.environments && match.environments.length > 0) {
    if (!input.environment) return false;
    const envLower = input.environment.toLowerCase();
    const matchedEnv = match.environments.some((e) => toolMatches(e.toLowerCase(), envLower));
    if (!matchedEnv) return false;
  }

  const args = input.args ?? {};
  if (match.args) {
    for (const [name, predicate] of Object.entries(match.args)) {
      const resolved = resolveArgPath(args, name);
      if (!resolved.found) return false;
      if (!argMatches(predicate, resolved.value)) return false;
    }
  }

  if (match.command) {
    if (!commandMatches(match.command, args)) return false;
  }

  return true;
}
