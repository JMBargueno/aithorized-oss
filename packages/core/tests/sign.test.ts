import { describe, expect, it } from 'vitest';
import {
  jwkThumbprint,
  publicJwkToKeyObject,
  privateJwkToKeyObject,
  ed25519PublicKeyToKeyObject,
  ed25519PrivateKeyToKeyObject,
  signEcdsaP256,
  verifyEcdsaP256,
  signEd25519,
  verifyEd25519,
  decisionSigningInput,
  actionSigningInput,
  enrollSigningInput,
  wsSigningInput,
  refreshSigningInput,
  httpSigningInput,
  CryptoError,
  encodeEcdsaDer
} from '../src/index.js';
import { loadVector } from '../src/vectors.js';

interface SigningVector {
  name: string;
  domain: string;
  signingInput: string;
  signature: string;
  object?: Record<string, unknown>;
  parts?: { method: string; path: string; timestamp: string; nonce: string; contentSha256: string };
  challenge?: string;
}

interface SigningNegative {
  name: string;
  description: string;
  signingInput: string;
  signature: string;
  expect: 'verify-false' | 'verify-true' | 'bad-der';
}

interface SigningVectors {
  testKey: { privateJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string } };
  vectors: SigningVector[];
  negatives: SigningNegative[];
}

describe('domain-separated signatures (checklist C-04, C-05)', () => {
  const { testKey, vectors, negatives } = loadVector<SigningVectors>('signing');
  const publicJwk = { kty: 'EC' as const, crv: 'P-256' as const, x: testKey.privateJwk.x, y: testKey.privateJwk.y };
  const privateJwk = testKey.privateJwk;

  it('every positive vector verifies', () => {
    for (const vector of vectors) {
      expect(verifyEcdsaP256(publicJwk, vector.signingInput, vector.signature), vector.name).toBe(true);
    }
  });

  it('freshly produced signatures verify (key round-trip through JWK)', () => {
    const sig = signEcdsaP256(privateJwk, decisionSigningInput({ a: 1, b: [true, null] }));
    expect(verifyEcdsaP256(publicJwk, decisionSigningInput({ a: 1, b: [true, null] }), sig)).toBe(true);
  });

  it('KeyObject path equals JWK path', () => {
    const key = privateJwkToKeyObject(privateJwk);
    const input = enrollSigningInput('challenge-1');
    const sig = signEcdsaP256(key, input);
    expect(verifyEcdsaP256(publicJwkToKeyObject(publicJwk), input, sig)).toBe(true);
  });

  it('string-to-sign builders produce the documented formats', () => {
    expect(decisionSigningInput({ v: 1 })).toBe('AITHORIZED-DECISION-V1\n{"v":1}');
    expect(actionSigningInput({ v: 1 })).toBe('AITHORIZED-ACTION-V1\n{"v":1}');
    expect(enrollSigningInput('abc')).toBe('AITHORIZED-ENROLL-V1\nabc');
    expect(wsSigningInput('abc')).toBe('AITHORIZED-WS-V1\nabc');
    expect(refreshSigningInput('dev_1', 'rt')).toBe('AITHORIZED-REFRESH-V1\ndev_1\nrt');
    expect(
      httpSigningInput({ method: 'POST', path: '/v1/x?y=1', timestamp: 't', nonce: 'n', contentSha256: 'h' })
    ).toBe('AITHORIZED-HTTP-V1\nPOST\n/v1/x?y=1\nt\nn\nh');
  });

  it('domain separation: a DECISION signature does not verify as ACTION', () => {
    const input = decisionSigningInput({ v: 1, decision: 'APPROVE' });
    const sig = signEcdsaP256(privateJwk, input);
    expect(verifyEcdsaP256(publicJwk, actionSigningInput({ v: 1, decision: 'APPROVE' }), sig)).toBe(false);
  });

  it('negatives behave as expected', () => {
    for (const negative of negatives) {
      if (negative.expect === 'verify-false') {
        expect(verifyEcdsaP256(publicJwk, negative.signingInput, negative.signature), negative.name).toBe(false);
      } else if (negative.expect === 'verify-true') {
        // High-S twins are normalized to their low-S canonical form (C-05).
        expect(verifyEcdsaP256(publicJwk, negative.signingInput, negative.signature), negative.name).toBe(true);
      } else if (negative.expect === 'bad-der') {
        let error: unknown;
        try {
          verifyEcdsaP256(publicJwk, negative.signingInput, negative.signature);
        } catch (e) {
          error = e;
        }
        expect(error, negative.name).toBeInstanceOf(CryptoError);
        expect((error as CryptoError).code).toBe('BAD_DER');
      }
    }
  });

  it('refuses r or s equal to the curve order n (range is [1, n-1], C-05)', () => {
    const n = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    const one = BigInt(1);
    for (const [r, s] of [
      [n, one],
      [one, n]
    ] as const) {
      const sig = Buffer.from(encodeEcdsaDer(r, s)).toString('base64url');
      let error: unknown;
      try {
        verifyEcdsaP256(publicJwk, 'x', sig);
      } catch (e) {
        error = e;
      }
      expect(error).toBeInstanceOf(CryptoError);
      expect((error as CryptoError).code).toBe('BAD_DER');
    }
  });

  it('Ed25519 round-trip and tamper detection', () => {
    const { key } = loadVector<{ key: { privateJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string } } }>(
      'bundle-verify'
    );
    const priv = ed25519PublicKeyToKeyObject({ kty: 'OKP', crv: 'Ed25519', x: key.privateJwk.x });
    const privKey = ed25519PrivateKeyToKeyObject({
      kty: 'OKP',
      crv: 'Ed25519',
      x: key.privateJwk.x,
      d: key.privateJwk.d
    });
    const sig = signEd25519(privKey, 'data-1');
    expect(verifyEd25519(priv, 'data-1', sig)).toBe(true);
    expect(verifyEd25519(priv, 'data-2', sig)).toBe(false);
  });
});

describe('JWK thumbprint (RFC 7638)', () => {
  it('matches the documented EC thumbprint (lexicographic members, full SHA-256, no padding)', () => {
    // The RFC 7638 section 3.1 RSA example is pinned in the CI cross-check
    // (NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs); this EC key is the
    // JOSE cookbook example with its RFC 7638-compliant thumbprint.
    const thumbprint = jwkThumbprint({
      kty: 'EC',
      crv: 'P-256',
      x: 'f85HhSIIZoLMd0PPSQ26k70v6PIce5abqhIjLAtqNAq',
      y: '9Uz0yHl2qGCE90PNiY6G_3Mf_03YPIQhYXHzK_Mdiqw'
    });
    expect(thumbprint).toBe('4nah4ulLSymy5MnWKva7hEkgdv1H3BFTS8CJmZmWJPg');
  });
});
