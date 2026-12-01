import { describe, expect, it } from 'vitest';
import { ed25519PublicKeyToKeyObject, verifyBundle, bundleStateFromVerification, loadPolicyYaml, PolicyError } from '../src/index.js';
import { loadVector } from '../src/vectors.js';

interface BundleVector {
  name: string;
  bundle: Record<string, unknown> & { signature: string; keyId: string };
  lastRefreshMs: number | null;
  expected: 'ok' | 'stale' | 'invalid';
}

interface BundleVectors {
  key: { keyId: string; publicJwk: { kty: string; crv: string; x: string } };
  nowMs: number;
  vectors: BundleVector[];
}

describe('policy bundle verification (checklist C-06)', () => {
  const { key, vectors, nowMs } = loadVector<BundleVectors>('bundle-verify');
  const pinnedKey = {
    keyId: key.keyId,
    publicKey: ed25519PublicKeyToKeyObject({ kty: 'OKP', crv: 'Ed25519', x: key.publicJwk.x })
  };
  // Staleness is measured against the vector's reference time, not the
  // wall clock, so the vectors are deterministic.
  const now = () => nowMs;

  for (const vector of vectors) {
    it(vector.name, () => {
      const verification = verifyBundle(vector.bundle, pinnedKey, now(), vector.lastRefreshMs ?? undefined);
      expect(verification.status, vector.name).toBe(vector.expected);
    });
  }

  it('state mapping for mergePolicies', () => {
    const ok = verifyBundle(vectors[0]!.bundle, pinnedKey, now(), vectors[0]!.lastRefreshMs ?? undefined);
    expect(bundleStateFromVerification(ok)).toBe('valid');
    const stale = verifyBundle(
      vectors[1]!.bundle,
      pinnedKey,
      now(),
      vectors[1]!.lastRefreshMs ?? undefined
    );
    expect(bundleStateFromVerification(stale)).toBe('stale');
    const invalid = verifyBundle(
      vectors[3]!.bundle,
      pinnedKey,
      now(),
      vectors[3]!.lastRefreshMs ?? undefined
    );
    expect(bundleStateFromVerification(invalid)).toBe('invalid');
    expect(bundleStateFromVerification(null)).toBe('missing');
  });
});

describe('policy loading (YAML, docs/02 section 3.4)', () => {
  const DOC_YAML = `
version: 1
defaults:
  unmatched: ALLOW
  ttlSeconds: 300
rules:
  - id: sql-destructive
    match: { tool: "sql.*", args: { query: { regex: "(?i)\\\\b(drop|truncate|delete|alter)\\\\b" } } }
    effect: REQUIRE_APPROVAL
    riskLevel: CRITICAL
    approversRequired: 1
  - id: stripe-refund-large
    match: { tool: "stripe.refund", args: { amount: { gt: 10000 } } }
    effect: REQUIRE_APPROVAL
    riskLevel: HIGH
  - id: ec2-terminate
    match: { tool: "aws.ec2.terminate" }
    effect: REQUIRE_APPROVAL
    riskLevel: CRITICAL
  - id: fs-delete-outside-tmp
    match: { tool: "fs.delete", args: { path: { notGlob: "/tmp/**" } } }
    effect: REQUIRE_APPROVAL
    riskLevel: HIGH
`;

  it('parses the documented YAML format', () => {
    const doc = loadPolicyYaml(DOC_YAML);
    expect(doc.version).toBe(1);
    expect(doc.rules).toHaveLength(4);
    expect(doc.rules[1]!.match.args?.amount).toEqual({ gt: 10000 });
  });

  it('rejects REQUIRE_APPROVAL without riskLevel', () => {
    expect(() =>
      loadPolicyYaml(
        `
defaults: { unmatched: ALLOW, ttlSeconds: 300 }
rules:
  - id: r1
    match: { tool: "x" }
    effect: REQUIRE_APPROVAL
`
      )
    ).toThrowError(/riskLevel/);
  });

  it('rejects duplicate rule ids', () => {
    expect(() =>
      loadPolicyYaml(
        `
defaults: { unmatched: ALLOW, ttlSeconds: 300 }
rules:
  - id: r1
    match: { tool: "x" }
    effect: ALLOW
  - id: r1
    match: { tool: "y" }
    effect: DENY
`
      )
    ).toThrowError(/duplicate/);
  });

  it('rejects auto-rules covering CRITICAL', () => {
    expect(() =>
      loadPolicyYaml(
        `
defaults: { unmatched: ALLOW, ttlSeconds: 300 }
rules: []
autoRules:
  - id: ar
    match: { tool: "x" }
    maxRiskLevel: CRITICAL
    expiresAt: "2026-12-01T00:00:00.000Z"
`
      )
    ).toThrowError(/CRITICAL/);
  });

  it('rejects invalid regexes at load time (fail-closed)', () => {
    expect(() =>
      loadPolicyYaml(
        `
defaults: { unmatched: ALLOW, ttlSeconds: 300 }
rules:
  - id: r1
    match: { tool: "x", args: { q: { regex: "(" } } }
    effect: DENY
`
      )
    ).toThrowError(PolicyError);
  });

  it('rejects unknown fields (strict schema)', () => {
    expect(() =>
      loadPolicyYaml(
        `
defaults: { unmatched: ALLOW, ttlSeconds: 300, surprise: 1 }
rules: []
`
      )
    ).toThrowError(PolicyError);
  });
});
