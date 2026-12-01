import { PolicyError } from '../errors.js';
import { jcs } from '../crypto/jcs.js';
import type { ArgPredicate, RuleMatch, EvalInput } from './types.js';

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
export function argMatches(predicate: ArgPredicate, value: unknown): boolean {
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

  if (typeof predicate.glob === 'string') {
    if (typeof value !== 'string' || !toolMatches(predicate.glob, value)) return false;
  }

  if (typeof predicate.notGlob === 'string') {
    // notGlob excludes string values matching the glob; other types pass.
    if (typeof value === 'string' && toolMatches(predicate.notGlob, value)) return false;
  }

  return true;
}

/**
 * A rule matches when its tool glob matches and every argument predicate
 * holds. A predicate referencing an absent argument fails the rule.
 */
export function ruleMatches(match: RuleMatch, input: EvalInput): boolean {
  if (!toolMatches(match.tool, input.tool)) return false;
  if (match.args) {
    const args = input.args ?? {};
    for (const [name, predicate] of Object.entries(match.args)) {
      if (!(name in args)) return false;
      if (!argMatches(predicate, args[name])) return false;
    }
  }
  return true;
}
