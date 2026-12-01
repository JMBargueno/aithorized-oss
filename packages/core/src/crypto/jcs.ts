import { JcsError } from '../errors.js';

/**
 * JSON Canonicalization Scheme (RFC 8785).
 *
 * - Object properties sorted by UTF-16 code unit sequence (RFC 8785 section 3.2.3).
 * - Strings escaped per RFC 8785 section 3.2.2.2 (lone surrogates are an error).
 * - Numbers serialized per ECMAScript (V8) shortest round-trip representation,
 *   per RFC 8785 section 3.2.2.3 ("including the Note 2 enhancement").
 *
 * The output of jcs() is a JCS document in Unicode; hash it as UTF-8 bytes.
 */

const MAX_DEPTH = 512;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Serialize a string per RFC 8785 section 3.2.2.2, including the double quotes. */
function serializeString(input: string): string {
  // Reject lone surrogates (RFC 8785: MUST terminate with an error).
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : -1;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new JcsError('lone high surrogate in string');
      }
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new JcsError('lone low surrogate in string');
    }
  }

  let out = '"';
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c === 0x22) {
      out += '\\"';
    } else if (c === 0x5c) {
      out += '\\\\';
    } else if (c < 0x20) {
      switch (c) {
        case 0x08:
          out += '\\b';
          break;
        case 0x09:
          out += '\\t';
          break;
        case 0x0a:
          out += '\\n';
          break;
        case 0x0c:
          out += '\\f';
          break;
        case 0x0d:
          out += '\\r';
          break;
        default:
          out += '\\u' + c.toString(16).padStart(4, '0');
      }
    } else {
      out += input.charAt(i);
    }
  }
  return out + '"';
}

/**
 * Serialize a finite number per RFC 8785 section 3.2.2.3: ECMAScript
 * (V8) shortest round-trip representation. Cross-checked against the
 * official Appendix B table and the json-canon reference package.
 */
function serializeNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new JcsError(`non-finite number is not JCS-serializable: ${n}`);
  }
  return String(n);
}

function serialize(value: unknown, depth: number): string {
  if (depth > MAX_DEPTH) {
    throw new JcsError('maximum nesting depth exceeded');
  }
  const t = typeof value;
  if (value === null) return 'null';
  if (t === 'string') return serializeString(value as string);
  if (t === 'number') return serializeNumber(value as number);
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t !== 'object') {
    throw new JcsError(`value of type '${t}' is not JCS-serializable`);
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    let out = '[';
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ',';
      out += serialize(value[i], depth + 1);
    }
    return out + ']';
  }
  if (!isPlainObject(value)) {
    throw new JcsError('only plain JSON objects are JCS-serializable (no class instances, Date, toJSON overrides)');
  }
  const keys = Object.keys(value).sort();
  if (keys.length === 0) return '{}';
  let out = '{';
  for (let i = 0; i < keys.length; i++) {
    if (i > 0) out += ',';
    const key = keys[i]!;
    out += serializeString(key) + ':' + serialize(value[key], depth + 1);
  }
  return out + '}';
}

/** Produce the JCS canonical form of a parsed JSON value. Throws JcsError on failure. */
export function jcs(value: unknown): string {
  return serialize(value, 0);
}
