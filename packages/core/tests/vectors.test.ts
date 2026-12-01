import { describe, expect, it } from 'vitest';
import { listVectorFiles, loadVector } from '../src/vectors.js';
import { payloadHash } from '../src/index.js';

interface PayloadHashVector {
  name: string;
  payload: unknown;
  payloadHash: string;
}

/**
 * Shared-vector integrity gate (checklist C-03).
 * The NestJS backend and the mobile app must run the same gate in their
 * CI against these committed files.
 */

describe('shared test vectors (C-03 cross-language gate)', () => {
  it('all five vector sets are present', () => {
    expect(listVectorFiles()).toEqual([
      'bundle-verify.json',
      'jcs.json',
      'payload-hash.json',
      'policy-eval.json',
      'signing.json'
    ]);
  });

  it('payload hashes are stable and key-order invariant', () => {
    const { vectors } = loadVector<{ vectors: PayloadHashVector[] }>('payload-hash');
    for (const vector of vectors) {
      expect(payloadHash(vector.payload), vector.name).toBe(vector.payloadHash);
    }
    const stripe = vectors.find((v) => v.name === 'stripe-refund')!;
    const reordered = vectors.find((v) => v.name === 'key-order-invariance')!;
    expect(payloadHash(reordered.payload)).toBe(stripe.payloadHash);
  });

  it('vector files carry the schema marker', () => {
    for (const file of listVectorFiles()) {
      const content = loadVector<{ $schema?: string }>(file.replace(/\.json$/, ''));
      expect(content.$schema).toBe('aithorized/test-vector/v1');
    }
  });
});
