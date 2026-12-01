import { describe, expect, it } from 'vitest';
import { payloadHash, feedbackHash, sha256, base64urlEncode, contentSha256, checkPayloadHash } from '../src/index.js';
import { loadVector } from '../src/vectors.js';

interface PayloadHashVector {
  name: string;
  payload: unknown;
  payloadHash: string;
}

describe('payload hashing (docs/03 section 1.5)', () => {
  it('matches the shared vectors', () => {
    const { vectors } = loadVector<{ vectors: PayloadHashVector[] }>('payload-hash');
    for (const vector of vectors) {
      expect(payloadHash(vector.payload), vector.name).toBe(vector.payloadHash);
    }
  });

  it('is invariant to key order', () => {
    const { vectors } = loadVector<{ vectors: PayloadHashVector[] }>('payload-hash');
    const stripe = vectors.find((v) => v.name === 'stripe-refund')!;
    const reordered = vectors.find((v) => v.name === 'key-order-invariance')!;
    expect(payloadHash(reordered.payload)).toBe(stripe.payloadHash);
    expect(checkPayloadHash(stripe.payload, stripe.payloadHash)).toBe(true);
  });

  it('produces the known SHA-256 of the empty string', () => {
    expect(base64urlEncode(sha256(''))).toBe('47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU');
  });

  it('feedbackHash is NFC-normalized (composed vs decomposed match)', () => {
    const composed = 'caf\u00e9'; // é as single code point (length 4)
    const decomposed = 'cafe\u0301'; // e + combining acute accent (length 5)
    expect(composed.length).toBe(4);
    expect(decomposed.length).toBe(5);
    expect(feedbackHash(composed)).toBe(feedbackHash(decomposed));
  });

  it('feedbackHash prefix format', () => {
    expect(feedbackHash('x')).toMatch(/^sha256:[A-Za-z0-9_-]{43}$/);
  });

  it('contentSha256 has no prefix', () => {
    expect(contentSha256('')).toBe('47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU');
  });

  it('detects tampered payloads', () => {
    const payload = { chargeId: 'ch_1', amount: 45000 };
    const hash = payloadHash(payload);
    expect(checkPayloadHash({ chargeId: 'ch_1', amount: 1 }, hash)).toBe(false);
  });
});
