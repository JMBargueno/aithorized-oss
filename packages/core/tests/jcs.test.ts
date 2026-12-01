import { describe, expect, it } from 'vitest';
import jsonCanon from 'json-canon';
import { jcs } from '../src/index.js';
import { loadVector } from '../src/vectors.js';
import { JcsError } from '../src/errors.js';

interface JcsVector {
  name: string;
  input: unknown;
  expected: string;
}

describe('jcs (RFC 8785)', () => {
  it('matches the shared test vectors (incl. official RFC samples)', () => {
    const { vectors } = loadVector<{ vectors: JcsVector[] }>('jcs');
    for (const vector of vectors) {
      expect(jcs(vector.input), vector.name).toBe(vector.expected);
    }
  });

  it('is byte-identical to the json-canon reference implementation', () => {
    let seed = 0x1234abcd;
    const rand = (): number => {
      seed ^= seed << 13;
      seed ^= seed >>> 17;
      seed ^= seed << 5;
      return (seed >>> 0) / 4294967296;
    };
    const randNum = (): number => {
      const exp = Math.floor(rand() * 600) - 300;
      const mant = rand();
      return mant * 10 ** exp;
    };
    const randString = (): string => {
      const len = Math.floor(rand() * 12);
      let s = '';
      for (let i = 0; i < len; i++) {
        const r = rand();
        if (r < 0.2) s += String.fromCharCode(0x20 + Math.floor(rand() * 0x5e));
        else if (r < 0.35) s += String.fromCharCode(0x00 + Math.floor(rand() * 0x20));
        else if (r < 0.5) s += String.fromCharCode(0x200 + Math.floor(rand() * 0x300));
        else if (r < 0.6) s += String.fromCharCode(0x10000 + Math.floor(rand() * 0x2000));
        else s += '"\\/\\b\\t\\n\\f\\r' [Math.floor(rand() * 9)];
      }
      return s;
    };
    const randValue = (depth: number): unknown => {
      const r = rand();
      if (depth > 3 || r < 0.35) {
        const rr = rand();
        if (rr < 0.2) return randNum();
        if (rr < 0.4) return randString();
        if (rr < 0.5) return rand() < 0.5;
        if (rr < 0.6) return null;
        if (rr < 0.8) return Math.floor(rand() * 1000);
        return rand() > 0.5 ? -0 : 0;
      }
      if (r < 0.7) {
        const obj: Record<string, unknown> = {};
        const n = Math.floor(rand() * 4);
        for (let i = 0; i < n; i++) obj[randString().slice(0, 6) || `k${i}`] = randValue(depth + 1);
        return obj;
      }
      return Array.from({ length: Math.floor(rand() * 4) }, () => randValue(depth + 1));
    };

    for (let i = 0; i < 500; i++) {
      const value = randValue(0);
      expect(jcs(value), `iteration ${i}`).toBe(jsonCanon(value));
    }
  });

  it('rejects lone high surrogates', () => {
    expect(() => jcs({ s: 'a\ud800b' })).toThrowError(JcsError);
  });

  it('rejects lone low surrogates', () => {
    expect(() => jcs({ s: 'a\udc00b' })).toThrowError(JcsError);
  });

  it('rejects NaN', () => {
    expect(() => jcs({ n: Number.NaN })).toThrowError(/non-finite/);
  });

  it('rejects Infinity', () => {
    expect(() => jcs({ n: Number.POSITIVE_INFINITY })).toThrowError(/non-finite/);
  });

  it('rejects non-plain objects (Date)', () => {
    expect(() => jcs({ d: new Date() })).toThrowError(JcsError);
  });

  it('rejects objects with toJSON overrides (fail-closed, no implicit serialization)', () => {
    const evil = Object.assign({}, { toJSON: () => ({ hacked: true }) });
    expect(() => jcs({ e: evil })).toThrowError(JcsError);
  });

  it('rejects excessive nesting depth', () => {
    let value: unknown = 1;
    for (let i = 0; i < 600; i++) value = { n: value };
    expect(() => jcs(value)).toThrowError(/depth/);
  });

  it('accepts surrogate pairs as valid strings', () => {
    expect(jcs({ s: '😀' })).toBe('{"s":"😀"}');
  });
});
