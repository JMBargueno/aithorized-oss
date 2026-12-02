import { toolMatches } from '../policy/match.js';

/**
 * Client-side redaction for payload previews (T-16).
 *
 * The hash is ALWAYS computed over the full, unredacted executable
 * payload (see crypto/hash.ts); redaction only affects what is shown in
 * payloadPreview. The app renders redacted fields as marked.
 */

export const REDACTED_VALUE = '[REDACTED]';

export interface RedactionConfig {
  /** Key-name globs that mark a value as secret wherever it appears (e.g. "*password*"). */
  keyGlobs?: string[];
  /** Explicit RFC 6901 JSON Pointers to redact. */
  paths?: string[];
  /** Regexes applied to string values; matching values are redacted. */
  valueRegexes?: string[];
  /** Max characters shown per field value in the preview. */
  maxValueLength?: number;
}

export interface PreviewField {
  /** JSON Pointer into the payload. */
  path: string;
  label: string;
  value: string;
  redacted?: boolean;
}

export interface RedactionResult {
  fields: PreviewField[];
  redactedPaths: string[];
}

export const DEFAULT_KEY_GLOBS = [
  '*password*',
  '*secret*',
  '*token*',
  '*credential*',
  '*apikey*',
  '*api_key*',
  '*privatekey*',
  '*private_key*',
  '*authorization*',
  '*cookie*'
];

/** High-confidence secret value patterns redacted by default in previews (PG-06). */
export const DEFAULT_VALUE_REGEXES = [
  '\\bAKIA[0-9A-Z]{16}\\b',
  '\\bgh[pousr]_[A-Za-z0-9]{20,}\\b',
  '\\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\\b',
  '\\bsk_(?:live|test)_[A-Za-z0-9]{16,}\\b',
  '-----BEGIN [A-Z ]*PRIVATE KEY-----',
  '\\bBearer\\s+[A-Za-z0-9._-]{20,}\\b'
];

function escapePointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

interface WalkContext {
  keyGlobs: string[];
  maxValueLength: number;
  valueRegexes: RegExp[];
  explicitPaths: Set<string>;
  redactedPaths: Set<string>;
  fields: PreviewField[];
}

function stringPreview(value: unknown, maxLength: number): string {
  let text: string;
  if (typeof value === 'string') text = value;
  else if (value === null) text = 'null';
  else {
    try {
      text = JSON.stringify(value);
    } catch {
      text = String(value);
    }
  }
  if (text.length > maxLength) {
    const head = Math.ceil(maxLength / 2);
    const tail = Math.floor(maxLength / 2);
    return text.slice(0, head) + '…' + text.slice(text.length - tail);
  }
  return text;
}

function isSecretKey(segment: string, keyGlobs: string[]): boolean {
  const lower = segment.toLowerCase();
  return keyGlobs.some((glob) => toolMatches(glob.toLowerCase(), lower));
}

/**
 * Walk the payload producing preview fields. A redacted node is emitted
 * as a single [REDACTED] field; its children are never expanded.
 */
function walk(value: unknown, pointer: string, segment: string | undefined, ctx: WalkContext): void {
  let redacted = segment !== undefined && isSecretKey(segment, ctx.keyGlobs);
  if (!redacted) redacted = ctx.explicitPaths.has(pointer);
  if (!redacted && typeof value === 'string' && ctx.valueRegexes.some((re) => re.test(value))) redacted = true;

  const isObject = typeof value === 'object' && value !== null && !Array.isArray(value);
  const record = isObject ? (value as Record<string, unknown>) : null;
  const keys: string[] | null = record
    ? Object.keys(record)
    : Array.isArray(value)
      ? value.map((_, i) => String(i))
      : null;

  if (!redacted && keys !== null && keys.length > 0) {
    for (const key of keys) {
      const child = record ? record[key] : (value as unknown[])[Number(key)];
      walk(child, `${pointer}/${escapePointer(key)}`, record ? key : undefined, ctx);
    }
    return;
  }

  if (redacted) ctx.redactedPaths.add(pointer);
  ctx.fields.push({
    path: pointer,
    label: segment ?? (pointer || '(root)'),
    value: redacted ? REDACTED_VALUE : stringPreview(value, ctx.maxValueLength),
    ...(redacted ? { redacted: true } : {})
  });
}

/**
 * Build a redacted preview of a payload. The returned fields are for
 * display only; hashing must use the original payload.
 */
export function redactForPreview(payload: unknown, config: RedactionConfig = {}): RedactionResult {
  let valueRegexes: RegExp[];
  try {
    const patterns = [...DEFAULT_VALUE_REGEXES, ...(config.valueRegexes ?? [])];
    valueRegexes = patterns.map((pattern) => new RegExp(pattern));
  } catch (err) {
    throw new Error(`invalid valueRegex: ${(err as Error).message}`, { cause: err });
  }
  const ctx: WalkContext = {
    keyGlobs: config.keyGlobs ?? DEFAULT_KEY_GLOBS,
    maxValueLength: config.maxValueLength ?? 120,
    valueRegexes,
    explicitPaths: new Set(config.paths ?? []),
    redactedPaths: new Set(),
    fields: []
  };
  walk(payload, '', undefined, ctx);
  return {
    fields: ctx.fields,
    redactedPaths: [...ctx.redactedPaths].sort()
  };
}
