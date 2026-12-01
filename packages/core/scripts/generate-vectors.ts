/**
 * Generates the shared test vectors committed under test-vectors/
 * (checklist C-03, docs/05-threat-model.md).
 *
 * The backend (NestJS) and the mobile app MUST run these same vectors in
 * their CI to guarantee byte-identical canonicalization, hashing and
 * signing. Run: pnpm --filter @aithorized/core vectors
 *
 * The embedded keys are TEST-ONLY fixture keys (never used in
 * production). All outputs are deterministic: the same code and keys
 * always produce the same files.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { payloadHash, feedbackHash, contentSha256, base64urlEncode, base64urlDecode } from '../src/crypto/hash.js';
import {
  signEcdsaP256,
  signEd25519,
  decisionSigningInput,
  actionSigningInput,
  enrollSigningInput,
  wsSigningInput,
  httpSigningInput,
  parseEcdsaDer,
  encodeEcdsaDer
} from '../src/crypto/sign.js';
import { privateJwkToKeyObject, ed25519PrivateKeyToKeyObject, type EcP256Jwk, type Ed25519Jwk } from '../src/crypto/jwk.js';
import { bundleSigningContent } from '../src/policy/bundle.js';

// ---------------------------------------------------------------------------
// TEST-ONLY fixture keys (committed on purpose; never use in production)
// ---------------------------------------------------------------------------

const EC_TEST_KEY: EcP256Jwk = {
  kty: 'EC',
  crv: 'P-256',
  x: '_eaTZYnf1UhL62zgfRZ5fZKlZK4kVC_awufQPXorpPc',
  y: 'wjlk9XFg7446-78IqCIyeA3Z6u7uMjU7HLCrYcJA_AY',
  d: 'P5hyjiY-dN5uArXx44aQHYIHUL8OjfatZp-sJG3uz5k'
};

const ED_TEST_KEY: Ed25519Jwk = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: 'PKuKyLAdhe711wpmrNFLQ3JqJ3aCZ-WwgJhjOStHeEc',
  d: 't-jaWfW9DGW3tFgAKKUEBqp3Bw6sHKgpB2abXnoqUoY'
};

const KEY_NOTE = 'TEST-ONLY fixture key. Never use in production or with real keys.';

// ---------------------------------------------------------------------------
// 1. JCS vectors (RFC 8785 official samples + additions)
// ---------------------------------------------------------------------------

const sortSampleInput = {
  '€': 'Euro Sign',
  '\r': 'Carriage Return',
  '\ufb33': 'Hebrew Letter Dalet With Dagesh',
  '1': 'One',
  '😀': 'Emoji: Grinning Face',
  '\u0080': 'Control',
  'ö': 'Latin Small Letter O With Diaeresis'
};

// Expected key order per RFC 8785 section 3.2.3 (UTF-16 code units).
// Per section 3.2.2.2 only U+0000-U+001F are escaped (\r stays as \r);
// U+0080 and U+FB33 are emitted as-is.
const sortSampleExpected =
  '{"\\r":"Carriage Return","1":"One","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}';

const primitivesSampleInput = {
  // The RFC 8785 sample input intentionally uses a value that does not
  // round-trip in IEEE 754; canonicalization is expected to round it.
  // eslint-disable-next-line no-loss-of-precision
  numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
  string: "\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"\u002f",
  literals: [null, true, false]
};

// Expected canonical form per RFC 8785 sections 3.2.2-3.2.3.
const primitivesSampleExpected =
  '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}';

// [value, expected canonical serialization of {"n": value}] — Appendix B table.
const NUMBER_SAMPLES: Array<[number, string]> = [
  [0, '{"n":0}'],
  [-0, '{"n":0}'], // minus zero serializes as 0 (Appendix B)
  [5e-324, '{"n":5e-324}'],
  [-5e-324, '{"n":-5e-324}'],
  [1.7976931348623157e308, '{"n":1.7976931348623157e+308}'],
  [-1.7976931348623157e308, '{"n":-1.7976931348623157e+308}'],
  [9007199254740992, '{"n":9007199254740992}'],
  [-9007199254740992, '{"n":-9007199254740992}'],
  [295147905179352830000, '{"n":295147905179352830000}'],
  [9.999999999999997e22, '{"n":9.999999999999997e+22}'],
  [1e23, '{"n":1e+23}'],
  [1.0000000000000001e23, '{"n":1.0000000000000001e+23}'],
  [999999999999999700000, '{"n":999999999999999700000}'],
  [999999999999999900000, '{"n":999999999999999900000}'],
  [1e21, '{"n":1e+21}'],
  [9.999999999999997e-7, '{"n":9.999999999999997e-7}'],
  [0.000001, '{"n":0.000001}'],
  [333333333.3333332, '{"n":333333333.3333332}'],
  [333333333.33333325, '{"n":333333333.33333325}'],
  [333333333.3333333, '{"n":333333333.3333333}'],
  [333333333.3333334, '{"n":333333333.3333334}'],
  [333333333.33333343, '{"n":333333333.33333343}'],
  [-0.0000033333333333333333, '{"n":-0.0000033333333333333333}'],
  [1424953923781206.25, '{"n":1424953923781206.2}'] // ECMAScript "Note 2" round-to-even
];

const jcsVectors = [
  { name: 'literal-true', input: true, expected: 'true' },
  { name: 'literal-false', input: false, expected: 'false' },
  { name: 'literal-null', input: null, expected: 'null' },
  { name: 'empty-object', input: {}, expected: '{}' },
  { name: 'empty-array', input: [], expected: '[]' },
  { name: 'simple-object', input: { foo: 'bar' }, expected: '{"foo":"bar"}' },
  { name: 'rfc8785-sort-sample', input: sortSampleInput, expected: sortSampleExpected },
  { name: 'rfc8785-primitives-sample', input: primitivesSampleInput, expected: primitivesSampleExpected },
  ...NUMBER_SAMPLES.map(([n, expected], i) => ({
    name: `number-${i}`,
    input: { n },
    expected
  })),
  { name: 'nested-sort', input: { b: { d: 1, c: 2 }, a: 1 }, expected: '{"a":1,"b":{"c":2,"d":1}}' },
  {
    name: 'array-object-sort-keeps-order',
    input: [
      { b: 1, a: 2 },
      1
    ],
    expected: '[{"a":2,"b":1},1]'
  },
  { name: 'unicode-key-beyond-bmp', input: { '😀': 1, a: 2 }, expected: '{"a":2,"😀":1}' },
  {
    name: 'string-escapes',
    input: { s: 'a"b\\c\u0001é😀\u2028' },
    // U+2028 (LINE SEPARATOR) is outside U+0000-U+001F and is kept as-is.
    expected: '{"s":"a\\"b\\\\c\\u0001é😀\u2028"}'
  },
  { name: 'empty-string', input: { s: '' }, expected: '{"s":""}' }
];

// ---------------------------------------------------------------------------
// 2. Payload-hash vectors
// ---------------------------------------------------------------------------

const stripePayload = {
  chargeId: 'ch_3PqX',
  amount: 45000,
  currency: 'eur',
  reason: 'requested_by_customer'
};

const payloadHashVectors = [
  { name: 'stripe-refund', payload: stripePayload },
  { name: 'empty-object', payload: {} },
  { name: 'sql-delete', payload: { query: "DELETE FROM orders WHERE created_at < '2023-01-01'", env: 'prod' } },
  {
    name: 'unicode-nested',
    payload: { 'café': { pi: 3.14159, ok: true }, list: [1, 'dos', null, { tres: 3 }] }
  },
  { name: 'key-order-invariance', payload: { currency: 'eur', chargeId: 'ch_3PqX', reason: 'requested_by_customer', amount: 45000 } }
];

// ---------------------------------------------------------------------------
// 3. Signing vectors (ECDSA P-256, domain-separated)
// ---------------------------------------------------------------------------

const NOW = '2026-11-27T10:16:41.502Z';
const NONCE = 'q8Jt0tqk2s0e6p7xYV3t3w';
const TENANT = 'ten_01JDTESTTENANT';
const REQUEST_ID = 'req_01JDF8Q4M2W0ZK7C3V9N6H5T1R';

const modifiedPayload = { ...stripePayload, amount: 20000 };
const feedbackText = 'Take a backup of the orders table first.';

const decisionApprove = {
  v: 1,
  tenantId: TENANT,
  requestId: REQUEST_ID,
  decision: 'APPROVE',
  payloadHash: payloadHash(stripePayload),
  finalPayloadHash: payloadHash(stripePayload),
  feedbackHash: null,
  policyVersion: 14,
  signedAt: NOW,
  nonce: NONCE
};

const decisionModified = {
  ...decisionApprove,
  decision: 'APPROVE_MODIFIED',
  finalPayloadHash: payloadHash(modifiedPayload)
};

const decisionReject = {
  ...decisionApprove,
  decision: 'REJECT',
  finalPayloadHash: null,
  feedbackHash: feedbackHash(feedbackText)
};

const actionAutorule = {
  v: 1,
  type: 'autorule.create',
  tenantId: TENANT,
  rule: {
    match: { tool: 'git.push', args: { remote: { eq: 'origin' }, branch: { glob: 'staging/**' } } },
    agentIds: ['agt_01JDCODER'],
    maxRiskLevel: 'MEDIUM',
    expiresAt: '2026-11-27T10:46:00.000Z',
    maxUses: 50,
    sourceRequestId: REQUEST_ID
  },
  signedAt: '2026-11-27T10:16:00.000Z',
  nonce: 'Zx81q2Lm9vBt4wK7'
};

const ENROLL_CHALLENGE = 'aithorized-challenge-2026-11-27';
const WS_CHALLENGE = 'wss-challenge-xyz789';

const decisionPkey = privateJwkToKeyObject(EC_TEST_KEY);

const signingVectors = [
  {
    name: 'decision-approve',
    domain: 'decision',
    object: decisionApprove,
    signingInput: decisionSigningInput(decisionApprove),
    signature: signEcdsaP256(decisionPkey, decisionSigningInput(decisionApprove))
  },
  {
    name: 'decision-approve-modified',
    domain: 'decision',
    object: decisionModified,
    signingInput: decisionSigningInput(decisionModified),
    signature: signEcdsaP256(decisionPkey, decisionSigningInput(decisionModified))
  },
  {
    name: 'decision-reject',
    domain: 'decision',
    object: decisionReject,
    signingInput: decisionSigningInput(decisionReject),
    signature: signEcdsaP256(decisionPkey, decisionSigningInput(decisionReject))
  },
  {
    name: 'action-autorule-create',
    domain: 'action',
    object: actionAutorule,
    signingInput: actionSigningInput(actionAutorule),
    signature: signEcdsaP256(decisionPkey, actionSigningInput(actionAutorule))
  },
  {
    name: 'enroll',
    domain: 'enroll',
    challenge: ENROLL_CHALLENGE,
    signingInput: enrollSigningInput(ENROLL_CHALLENGE),
    signature: signEcdsaP256(decisionPkey, enrollSigningInput(ENROLL_CHALLENGE))
  },
  {
    name: 'ws',
    domain: 'ws',
    challenge: WS_CHALLENGE,
    signingInput: wsSigningInput(WS_CHALLENGE),
    signature: signEcdsaP256(decisionPkey, wsSigningInput(WS_CHALLENGE))
  },
  {
    name: 'http',
    domain: 'http',
    parts: {
      method: 'POST',
      path: `/v1/requests/${REQUEST_ID}/decision`,
      timestamp: NOW,
      nonce: NONCE,
      contentSha256: contentSha256(JSON.stringify(decisionReject))
    },
    signingInput: httpSigningInput({
      method: 'POST',
      path: `/v1/requests/${REQUEST_ID}/decision`,
      timestamp: NOW,
      nonce: NONCE,
      contentSha256: contentSha256(JSON.stringify(decisionReject))
    }),
    signature: signEcdsaP256(
      decisionPkey,
      httpSigningInput({
        method: 'POST',
        path: `/v1/requests/${REQUEST_ID}/decision`,
        timestamp: NOW,
        nonce: NONCE,
        contentSha256: contentSha256(JSON.stringify(decisionReject))
      })
    )
  }
];

const P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

const decisionSigBytes = base64urlDecode(signingVectors[0]!.signature);
const parsedSig = parseEcdsaDer(decisionSigBytes);
if (!parsedSig) throw new Error('failed to parse fixture signature');
// Build the high-S twin (s' = n - s) of the fixture's low-S signature.
const highSDer = encodeEcdsaDer(parsedSig.r, P256_N - parsedSig.s);

const tamperedDecision = { ...decisionApprove, requestId: REQUEST_ID + 'TAMPERED' };

const signingNegatives = [
  {
    name: 'tampered-object',
    description: 'Signature over the original object does not verify against a modified object.',
    signingInput: decisionSigningInput(tamperedDecision),
    signature: signingVectors[0]!.signature,
    expect: 'verify-false'
  },
  {
    name: 'wrong-domain',
    description: 'An ACTION-domain signature does not verify against a DECISION signing input.',
    signingInput: signingVectors[0]!.signingInput,
    signature: signingVectors[3]!.signature,
    expect: 'verify-false'
  },
  {
    name: 'high-s-normalized',
    description:
      'High-S twin of a valid signature normalizes to its low-S canonical form and verifies (checklist C-05).',
    signingInput: signingVectors[0]!.signingInput,
    signature: base64urlEncode(highSDer),
    expect: 'verify-true'
  },
  {
    name: 'trailing-der-bytes',
    description: 'DER with trailing garbage must be rejected.',
    signingInput: signingVectors[0]!.signingInput,
    signature: base64urlEncode(new Uint8Array([...decisionSigBytes, 0xff])),
    expect: 'bad-der'
  },
  {
    name: 'garbage-base64',
    description: 'Not base64url at all.',
    signingInput: signingVectors[0]!.signingInput,
    signature: '!!!not-base64!!!',
    expect: 'verify-false'
  }
];

// ---------------------------------------------------------------------------
// 4. Policy evaluation vectors
// ---------------------------------------------------------------------------

const POLICY = {
  version: 14,
  defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
  rules: [
    {
      id: 'sql-block-drop',
      match: { tool: 'sql.*', args: { query: { regex: '(?i)\\bdrop\\b' } } },
      effect: 'DENY'
    },
    {
      id: 'sql-destructive',
      match: { tool: 'sql.*', args: { query: { regex: '(?i)\\b(drop|truncate|delete|alter)\\b' } } },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'CRITICAL'
    },
    {
      id: 'stripe-refund-large',
      match: { tool: 'stripe.refund', args: { amount: { gt: 10000 } } },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'HIGH'
    },
    { id: 'stripe-refund-any', match: { tool: 'stripe.refund' }, effect: 'OBSERVE' },
    {
      id: 'fs-delete-outside-tmp',
      match: { tool: 'fs.delete', args: { path: { notGlob: '/tmp/**' } } },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'HIGH',
      approversRequired: 1,
      ttlSeconds: 600
    },
    { id: 'fs-delete-any', match: { tool: 'fs.delete' }, effect: 'OBSERVE' },
    {
      id: 'git-push-approve',
      match: { tool: 'git.push' },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'MEDIUM'
    },
    {
      id: 'slow-op',
      match: { tool: 'slow.op' },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'MEDIUM',
      ttlSeconds: 7200
    },
    { id: 'ping-deny', match: { tool: 'ping' }, effect: 'DENY' }
  ],
  autoRules: [
    {
      id: 'ar-git-push-staging',
      match: { tool: 'git.push', args: { remote: { eq: 'origin' }, branch: { glob: 'staging/**' } } },
      agentIds: ['agt_01JDCODER'],
      maxRiskLevel: 'MEDIUM',
      expiresAt: '2026-12-01T00:00:00.000Z',
      maxUses: 50,
      uses: 12
    },
    {
      id: 'ar-slow-maxed',
      match: { tool: 'slow.op' },
      agentIds: ['agt_01JDCODER'],
      maxRiskLevel: 'MEDIUM',
      expiresAt: '2026-12-01T00:00:00.000Z',
      maxUses: 5,
      uses: 5
    }
  ]
};

const EVAL_NOW_MS = Date.parse('2026-11-27T10:00:00.000Z');
const EVAL_AFTER_AUTO_EXPIRY_MS = Date.parse('2026-12-02T00:00:00.000Z');

const policyEvalVectors = [
  {
    name: 'kill-switch',
    input: { tool: 'stripe.refund', args: { amount: 45000 }, agentId: 'agt_01JDBILLINGBOT', nowMs: EVAL_NOW_MS },
    flags: { killSwitchActive: true },
    expected: { effect: 'DENY', reason: 'KILL_SWITCH' }
  },
  {
    name: 'breaker-frozen',
    input: { tool: 'stripe.refund', args: { amount: 45000 }, agentId: 'agt_01JDBILLINGBOT', nowMs: EVAL_NOW_MS },
    flags: { breakerState: 'FROZEN' },
    expected: { effect: 'DENY', reason: 'CIRCUIT_BREAKER' }
  },
  {
    name: 'deny-beats-approval',
    input: {
      tool: 'sql.execute',
      args: { query: 'DROP TABLE users' },
      agentId: 'agt_01JDCODER',
      environment: 'prod',
      nowMs: EVAL_NOW_MS
    },
    flags: {},
    expected: { effect: 'DENY', reason: 'DENY_RULE', ruleId: 'sql-block-drop' }
  },
  {
    name: 'approval-critical-sql',
    input: {
      tool: 'sql.execute',
      args: { query: 'DELETE FROM sessions WHERE expired' },
      agentId: 'agt_01JDCODER',
      environment: 'prod',
      nowMs: EVAL_NOW_MS
    },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'sql-destructive',
      riskLevel: 'CRITICAL',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'refund-large',
    input: { tool: 'stripe.refund', args: { amount: 45000 }, agentId: 'agt_01JDBILLINGBOT', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'stripe-refund-large',
      riskLevel: 'HIGH',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'refund-observe',
    input: { tool: 'stripe.refund', args: { amount: 5000 }, agentId: 'agt_01JDBILLINGBOT', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: { effect: 'OBSERVE', reason: 'OBSERVE_RULE', ruleId: 'stripe-refund-any' }
  },
  {
    name: 'fs-delete-outside-tmp',
    input: { tool: 'fs.delete', args: { path: '/var/data/x' }, agentId: 'agt_01JDCODER', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'fs-delete-outside-tmp',
      riskLevel: 'HIGH',
      approversRequired: 1,
      ttlSeconds: 600
    }
  },
  {
    name: 'fs-delete-tmp-observe',
    input: { tool: 'fs.delete', args: { path: '/tmp/x' }, agentId: 'agt_01JDCODER', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: { effect: 'OBSERVE', reason: 'OBSERVE_RULE', ruleId: 'fs-delete-any' }
  },
  {
    name: 'auto-rule-allows',
    input: {
      tool: 'git.push',
      args: { remote: 'origin', branch: 'staging/feat-x' },
      agentId: 'agt_01JDCODER',
      nowMs: EVAL_NOW_MS
    },
    flags: {},
    expected: {
      effect: 'ALLOW',
      reason: 'AUTO_RULE',
      ruleId: 'git-push-approve',
      autoRuleId: 'ar-git-push-staging',
      riskLevel: 'MEDIUM',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'auto-rule-agent-scope',
    input: {
      tool: 'git.push',
      args: { remote: 'origin', branch: 'staging/feat-x' },
      agentId: 'agt_OTHER',
      nowMs: EVAL_NOW_MS
    },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'git-push-approve',
      riskLevel: 'MEDIUM',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'auto-rule-branch-not-covered',
    input: {
      tool: 'git.push',
      args: { remote: 'origin', branch: 'prod' },
      agentId: 'agt_01JDCODER',
      nowMs: EVAL_NOW_MS
    },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'git-push-approve',
      riskLevel: 'MEDIUM',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'auto-rule-expired',
    input: {
      tool: 'git.push',
      args: { remote: 'origin', branch: 'staging/feat-x' },
      agentId: 'agt_01JDCODER',
      nowMs: EVAL_AFTER_AUTO_EXPIRY_MS
    },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'git-push-approve',
      riskLevel: 'MEDIUM',
      approversRequired: 1,
      ttlSeconds: 300
    }
  },
  {
    name: 'auto-rule-max-uses-and-ttl-clamp',
    input: { tool: 'slow.op', args: {}, agentId: 'agt_01JDCODER', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: 'slow-op',
      riskLevel: 'MEDIUM',
      approversRequired: 1,
      ttlSeconds: 3600
    }
  },
  {
    name: 'unmatched-allow',
    input: { tool: 'other.tool', args: {}, agentId: 'agt_01JDCODER', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: { effect: 'ALLOW', reason: 'DEFAULT' }
  },
  {
    name: 'deny-simple',
    input: { tool: 'ping', args: {}, agentId: 'agt_01JDCODER', nowMs: EVAL_NOW_MS },
    flags: {},
    expected: { effect: 'DENY', reason: 'DENY_RULE', ruleId: 'ping-deny' }
  }
];

// ---------------------------------------------------------------------------
// 5. Bundle verification vectors (Ed25519)
// ---------------------------------------------------------------------------

const BUNDLE_NOW_MS = Date.parse('2026-11-27T12:00:00.000Z');

const edPriv = ed25519PrivateKeyToKeyObject(ED_TEST_KEY);

const bundleBody = {
  version: 14,
  keyId: 'aithorized-policy-2026',
  defaults: { unmatched: 'OBSERVE', ttlSeconds: 300 },
  rules: [
    {
      id: 'stripe-refund-large',
      match: { tool: 'stripe.refund', args: { amount: { gt: 10000 } } },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'HIGH'
    }
  ],
  autoRules: []
};

const signedBundle = { ...bundleBody, signature: signEd25519(edPriv, bundleSigningContent(bundleBody)) };

const tamperedBundle = {
  ...signedBundle,
  rules: [{ ...bundleBody.rules[0]!, riskLevel: 'LOW' }]
};

const wrongKeyIdBundle = { ...signedBundle, keyId: 'other-policy-key' };

const bundleVectors = [
  { name: 'valid', bundle: signedBundle, lastRefreshMs: BUNDLE_NOW_MS, expected: 'ok' },
  { name: 'stale-25h', bundle: signedBundle, lastRefreshMs: BUNDLE_NOW_MS - 25 * 3600 * 1000, expected: 'stale' },
  { name: 'fresh-boundary-23h', bundle: signedBundle, lastRefreshMs: BUNDLE_NOW_MS - 23 * 3600 * 1000, expected: 'ok' },
  { name: 'tampered-rule', bundle: tamperedBundle, lastRefreshMs: BUNDLE_NOW_MS, expected: 'invalid' },
  { name: 'wrong-key-id', bundle: wrongKeyIdBundle, lastRefreshMs: BUNDLE_NOW_MS, expected: 'invalid' }
];

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

const outDir = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'test-vectors');
mkdirSync(outDir, { recursive: true });

function write(name: string, content: unknown): void {
  writeFileSync(join(outDir, `${name}.json`), JSON.stringify(content, null, 2) + '\n', 'utf8');
  console.log(`wrote test-vectors/${name}.json`);
}

write('jcs', {
  $schema: 'aithorized/test-vector/v1',
  name: 'jcs',
  description:
    'RFC 8785 JCS canonicalization. Expected values for the RFC samples are transcribed from the RFC text; number samples are from Appendix B.',
  vectors: jcsVectors
});

write('payload-hash', {
  $schema: 'aithorized/test-vector/v1',
  name: 'payload-hash',
  description: 'payloadHash = "sha256:" + base64url(SHA-256(UTF8(JCS(payload)))) (docs/03 section 1.5).',
  vectors: payloadHashVectors.map((v) => ({ name: v.name, payload: v.payload, payloadHash: payloadHash(v.payload) })),
  note: 'key-order-invariance must hash identically to stripe-refund'
});

write('signing', {
  $schema: 'aithorized/test-vector/v1',
  name: 'signing',
  description:
    'ECDSA P-256 domain-separated signatures (docs/03 sections 1.3-1.4). Signing inputs are UTF-8; signatures are base64url(DER).',
  testKey: { note: KEY_NOTE, privateJwk: EC_TEST_KEY },
  vectors: signingVectors,
  negatives: signingNegatives
});

write('policy-eval', {
  $schema: 'aithorized/test-vector/v1',
  name: 'policy-eval',
  description:
    'Deterministic policy evaluation (docs/02 section 3.4). Order: kill switch -> breaker -> DENY -> auto-rules -> REQUIRE_APPROVAL -> OBSERVE -> default.',
  policy: POLICY,
  vectors: policyEvalVectors
});

write('bundle-verify', {
  $schema: 'aithorized/test-vector/v1',
  name: 'bundle-verify',
  description:
    'Ed25519 policy bundle verification (checklist C-06). Signature over JCS(bundle without "signature").',
  key: { note: KEY_NOTE, keyId: 'aithorized-policy-2026', privateJwk: ED_TEST_KEY, publicJwk: { kty: 'OKP', crv: 'Ed25519', x: ED_TEST_KEY.x } },
  nowMs: BUNDLE_NOW_MS,
  vectors: bundleVectors
});

console.log('done.');
